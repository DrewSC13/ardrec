//! # Español
//!
//! Base compilable del ejecutor técnico de ARDREC.
//! Esta etapa establece únicamente la identidad del paquete.
//! La ejecución de herramientas y el protocolo permanecen pendientes.
//!
//! # English
//!
//! Buildable baseline for the ARDREC technical executor.
//! This stage establishes only the package identity.
//! Tool execution and the protocol remain pending.

/// Versión de desarrollo declarada en Cargo.
///
/// Development version declared in Cargo.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Encuadre de mensajes para el canal local.
pub mod transport;

/// Contratos de mensajes sin efectos operacionales.
pub mod messages;

/// Diario técnico durable con recuperación y consultas.
pub mod journal;

/// Consultas durables por un canal Unix de uso exclusivo.
pub mod reconciliation_transport;

/// Magnitudes analíticas exactas independientes del protocolo operacional.
pub mod magnitudes;

/// Duración monotónica local independiente de UTC.
pub mod timing;

/// Identidad del par antes de intercambiar consultas.
pub mod peer_identity;

/// Contratos tipados no ejecutables / Non-executable typed contract review.
pub mod contract_gate;

/// Diagnóstico sintético P8-R7; solo denegación / deny-only synthetic diagnostics.
pub mod p8_diagnostic;

/// Contrato puro de presupuesto y consumo P8; nunca autoriza despacho.
pub mod p8_resource_contract;

/// Captura acotada sintética sin ejecución ni autorización.
pub mod p8_bounded_capture;

/// Frontera de aborto irreversible de captura sintética P8.
pub mod p8_terminal_capture;

/// Integración sintética R10/R13 con captura terminal, sin despacho.
pub mod p8_contract_bridge;

/// Evidencia documental versionada, sin autoridad operacional.
pub mod p8_evidence_boundary;

/// Revisión de admisión integrada P8, sin permiso de ejecución.
pub mod p8_integrated_admission;

/// P9: supervisión local de procesos de prueba, sin despacho.
pub mod p9_process_supervision;

/// R99: observación TCP SSH local, sin autoridad operacional.
pub mod r99_ssh_loopback;

/// R105: KEXINIT SSHv2 acotado a loopback; sin autenticacion ni P8.
pub mod r105_ssh_kexinit_loopback;

/// P9-R11: sondeo no operativo de identidad de testigos Linux.
#[cfg(target_os = "linux")]
pub mod p9_r11_witness_probe;

/// Identidad de contenido de material capturado, sin autoridad operacional.
pub mod receipt_material;
