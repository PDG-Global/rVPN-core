//! Windows-specific helpers (wintun driver loading, route/DNS management,
//! NRPT rule management, the rvpn-service control pipe — all WFP filter
//! state is owned by the service, the client holds none).

pub mod nrpt;
pub mod routes;
mod sec;
pub mod service_pipe;
pub mod wintun;
