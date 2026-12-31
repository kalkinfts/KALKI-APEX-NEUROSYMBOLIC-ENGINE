use anyhow::Result;
use futures::StreamExt;
use libp2p::{
    gossipsub, identity,
    kad::{store::MemoryStore, Behaviour as Kademlia},
    noise,
    swarm::NetworkBehaviour,
    tcp, yamux, PeerId, Swarm, SwarmBuilder,
};
use std::time::Duration;

#[derive(NetworkBehaviour)]
struct MeshBehaviour {
    kad: Kademlia<MemoryStore>,
    gossip: gossipsub::Behaviour,
}

#[tokio::main]
async fn main() -> Result<()> {
    let key = identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    let topic = gossipsub::IdentTopic::new("lattice.compute.bid.v1");
    let mut swarm: Swarm<MeshBehaviour> = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_behaviour(|key| {
            let peer = PeerId::from(key.public());
            let kad = Kademlia::new(peer, MemoryStore::new(peer));
            let cfg = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_millis(250))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .build()
                .expect("valid gossipsub config");
            let mut gossip =
                gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Signed(key.clone()), cfg)
                    .expect("valid gossipsub behaviour");
            gossip.subscribe(&topic).expect("subscribe to bid topic");
            MeshBehaviour { kad, gossip }
        })?
        .build();

    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?;
    println!("lattice edge node {peer_id}; listening for peers");
    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                if let libp2p::swarm::SwarmEvent::Behaviour(
                    MeshBehaviourEvent::Gossip(gossipsub::Event::Message { message, .. })
                ) = event {
                    println!("bid message: {}", String::from_utf8_lossy(&message.data));
                }
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(())
}
