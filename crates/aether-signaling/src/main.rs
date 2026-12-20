use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use std::{collections::HashMap, env, net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, Mutex};

const MAX_ROOMS: usize = 1024;
const ROOM_BUFFER: usize = 64;
const MAX_SIGNAL_BYTES: usize = 16 * 1024;

#[derive(Clone)]
struct AppState {
    rooms: Arc<Mutex<HashMap<String, broadcast::Sender<String>>>>,
    token: Arc<String>,
}

#[tokio::main]
async fn main() {
    let token = env::var("AETHER_SIGNALING_TOKEN")
        .expect("AETHER_SIGNALING_TOKEN must be set to a high-entropy secret");
    assert!(
        token.len() >= 43,
        "signaling token must encode at least 32 random bytes as unpadded base64url"
    );
    assert!(
        token
            .bytes()
            .all(|byte| { byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' }),
        "signaling token must use base64url-safe characters for browser subprotocol auth"
    );
    let state = AppState {
        rooms: Arc::new(Mutex::new(HashMap::new())),
        token: Arc::new(token),
    };
    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/signal/{room}", get(signal))
        .with_state(state);
    let address: SocketAddr = env::var("AETHER_SIGNALING_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8787".to_string())
        .parse()
        .expect("valid AETHER_SIGNALING_ADDR");
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("bind listener");
    axum::serve(listener, app).await.expect("serve signaling");
}

async fn signal(
    ws: WebSocketUpgrade,
    Path(room): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let requested_protocols: Vec<String> = ws
        .requested_protocols()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect();
    if !valid_room(&room) || !authorized(&headers, &requested_protocols, &state.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (sender, receiver) = {
        let mut rooms = state.rooms.lock().await;
        let sender = if let Some(existing) = rooms.get(&room) {
            existing.clone()
        } else {
            if rooms.len() >= MAX_ROOMS {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            let sender = broadcast::channel(ROOM_BUFFER).0;
            rooms.insert(room.clone(), sender.clone());
            sender
        };
        // Subscribe while holding the room lock so cleanup cannot remove a room
        // between selecting its sender and registering this peer.
        let receiver = sender.subscribe();
        (sender, receiver)
    };
    Ok(ws
        .max_message_size(MAX_SIGNAL_BYTES)
        .max_frame_size(MAX_SIGNAL_BYTES)
        .protocols(["aether-forge.v1"])
        .on_upgrade(move |socket| handle_socket(socket, room, state, sender, receiver)))
}

fn valid_room(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= 64
        && room
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn authorized(headers: &HeaderMap, requested_protocols: &[String], expected: &str) -> bool {
    let header_token = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let browser_token = requested_protocols
        .iter()
        .find_map(|protocol| protocol.strip_prefix("aether-forge.bearer."));
    let Some(provided) = header_token.or(browser_token) else {
        return false;
    };
    provided.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1
}

fn valid_signal_payload(payload: &str) -> bool {
    if payload.len() > MAX_SIGNAL_BYTES {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(payload) else {
        return false;
    };
    matches!(
        value.get("type").and_then(serde_json::Value::as_str),
        Some("offer" | "answer" | "ice" | "leave")
    )
}

async fn handle_socket(
    socket: WebSocket,
    room: String,
    state: AppState,
    sender: broadcast::Sender<String>,
    mut receiver: broadcast::Receiver<String>,
) {
    let (mut sink, mut stream) = socket.split();
    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(payload))) => {
                        if valid_signal_payload(&payload) {
                            let _ = sender.send(payload.to_string());
                        } else {
                            let _ = sink.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        if sink.send(Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Binary(_))) => {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Err(_)) => break,
                }
            }
            outgoing = receiver.recv() => {
                match outgoing {
                    Ok(payload) => {
                        if sink.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    drop(receiver);
    let mut rooms = state.rooms.lock().await;
    if sender.receiver_count() == 0
        && rooms
            .get(&room)
            .is_some_and(|current| current.same_channel(&sender))
    {
        rooms.remove(&room);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_names_are_bounded_and_safe() {
        assert!(valid_room("team-42"));
        assert!(!valid_room("../admin"));
        assert!(!valid_room(""));
        assert!(!valid_room(&"x".repeat(65)));
    }

    #[test]
    fn only_known_signal_types_are_accepted() {
        assert!(valid_signal_payload(r#"{"type":"offer","sdp":"v=0"}"#));
        assert!(valid_signal_payload(
            r#"{"type":"ice","candidate":"candidate"}"#
        ));
        assert!(!valid_signal_payload(r#"{"type":"exec","command":"no"}"#));
        assert!(!valid_signal_payload("not-json"));
        assert!(!valid_signal_payload(&"x".repeat(MAX_SIGNAL_BYTES + 1)));
    }

    #[test]
    fn bearer_token_must_match() {
        let mut headers = HeaderMap::new();
        let token = "01234567890123456789012345678901";
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        assert!(authorized(&headers, &[], token));
        assert!(!authorized(&headers, &[], "different-secret"));
        let browser_protocols = vec![
            "aether-forge.v1".to_string(),
            format!("aether-forge.bearer.{token}"),
        ];
        assert!(authorized(&HeaderMap::new(), &browser_protocols, token));
        assert!(!authorized(
            &HeaderMap::new(),
            &["aether-forge.bearer.wrong-token".to_string()],
            token
        ));
    }
}
