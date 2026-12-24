/** Browser-compatible state-transition gate. A production zkVM verifier is injected. */
const HEX_32 = /^[0-9a-f]{64}$/;
export class TransitionError extends Error {}
export class SovereignRepoLightClient {
  #head;
  #verifyProof;
  constructor({ genesisRoot, verifyProof }) {
    if (!HEX_32.test(genesisRoot)) throw new TransitionError("invalid genesis root");
    this.#head = genesisRoot;
    this.#verifyProof = verifyProof;
  }
  get head() { return this.#head; }
  async accept(transition) {
    if (transition?.protocol !== "kalki.zk-transition.v1") throw new TransitionError("unsupported transition protocol");
    for (const key of ["previous_root", "new_root", "invariant_set_hash", "verifying_key_hash"]) {
      if (typeof transition[key] !== "string" || !HEX_32.test(transition[key])) throw new TransitionError("invalid " + key);
    }
    if (transition.previous_root !== this.#head) throw new TransitionError("fork or stale transition");
    if (typeof this.#verifyProof !== "function") throw new TransitionError("no production zkVM verifier configured; fail closed");
    const decode = (value) => {
      if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
        throw new TransitionError("invalid base64 proof envelope");
      }
      return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
    };
    const valid = await this.#verifyProof({
      proof: decode(transition.proof_b64),
      publicValues: decode(transition.public_values_b64),
      verifyingKeyHash: transition.verifying_key_hash,
    });
    if (valid !== true) throw new TransitionError("zkVM proof rejected");
    this.#head = transition.new_root;
    return this.#head;
  }
}
