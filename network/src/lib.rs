// Asterias-Q network layer.
//
// Modules:
//   message     — Message enum and PeerId type
//   peer        — PeerStore: tracking connected peers and their chain tips
//   propagation — Node: mines blocks, handles inbound messages (in-process simulation)
//   sync        — sync_from: bring a behind node up to date from an ahead node
//   transport   — TCP framing for real network connections

pub mod message;
pub mod peer;
pub mod propagation;
pub mod sync;
pub mod transport;
