//! Single-operation offline contract. See ADR 0027 for the trust boundary.
pub use crate::metadata::InstallPlan as ArtifactDescriptor;
use crate::qlfs::{InstanceId, OperationId, RevisionId};
use sha1::{Digest, Sha1};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    WindowsX64,
    Unsupported,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    MojangOffline,
    Fixture,
    Unsupported,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameVersion {
    Vanilla1211,
}
impl GameVersion {
    pub fn parse(s: &str) -> Result<Self, ErrorKind> {
        match s {
            "1.21.1" => Ok(Self::Vanilla1211),
            _ => Err(ErrorKind::Version),
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::Vanilla1211 => "1.21.1",
        }
    }
}
/// Required runtime family only. A1 must pin a specific executable separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeId {
    Delta21,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallIntent {
    pub operation: OperationId,
    pub instance: InstanceId,
    pub base: RevisionId,
    pub target: Target,
    pub game: GameVersion,
    pub runtime: RuntimeId,
    pub provider: Provider,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Platform,
    Provider,
    Version,
    Metadata,
    Stale,
    State,
    Integrity,
    Unsupported,
}
impl ErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Platform => "QC001",
            Self::Provider => "QC002",
            Self::Version => "QC003",
            Self::Metadata => "QC004",
            Self::Stale => "QC005",
            Self::State => "QC006",
            Self::Integrity => "QC007",
            Self::Unsupported => "QC008",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    intent: InstallIntent,
    artifact: ArtifactDescriptor,
    descriptor_sha256: String,
}
impl Lock {
    pub fn intent(&self) -> &InstallIntent {
        &self.intent
    }
    pub fn artifact(&self) -> &ArtifactDescriptor {
        &self.artifact
    }
    pub fn descriptor_sha256(&self) -> &str {
        &self.descriptor_sha256
    }
}
/// A0 can only attest a verified fixture. No installation or entitlement evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledReceipt {
    lock: Lock,
    sha256: String,
}
impl InstalledReceipt {
    pub fn lock(&self) -> &Lock {
        &self.lock
    }
    pub fn verified_sha256(&self) -> &str {
        &self.sha256
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Planned,
    Cancelled,
    RecoveryRequired,
    FixtureVerified,
    Ready,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    pub operation: OperationId,
    pub state: State,
    pub completed: u64,
    pub total: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub fixture_verification: bool,
    pub installation: bool,
    pub launch: bool,
}
/// A single owned operation. No registry or cross-process idempotency.
pub struct Core {
    lock: Lock,
    state: State,
    receipt: Option<InstalledReceipt>,
}
impl Core {
    pub fn validate(i: &InstallIntent) -> Result<(), ErrorKind> {
        if i.target != Target::WindowsX64 {
            return Err(ErrorKind::Platform);
        }
        if i.provider == Provider::Unsupported {
            return Err(ErrorKind::Provider);
        }
        Ok(())
    }
    pub fn plan(
        intent: InstallIntent,
        manifest: &[u8],
        descriptor: &[u8],
    ) -> Result<Self, ErrorKind> {
        Self::validate(&intent)?;
        let artifact = crate::metadata::parse_plan(intent.game.id(), manifest, descriptor, true)
            .map_err(|_| ErrorKind::Metadata)?;
        Ok(Self {
            lock: Lock {
                intent,
                artifact,
                descriptor_sha256: crate::platform::sha256(descriptor),
            },
            state: State::Planned,
            receipt: None,
        })
    }
    pub fn lock(&self) -> &Lock {
        &self.lock
    }
    pub fn inspect(&self) -> Capabilities {
        Capabilities {
            fixture_verification: self.lock.intent.provider == Provider::Fixture,
            installation: false,
            launch: false,
        }
    }
    pub fn status(&self) -> Progress {
        let total = self.lock.artifact.bytes();
        Progress {
            operation: self.lock.intent.operation.clone(),
            state: self.state,
            total,
            completed: if self.receipt.is_some() { total } else { 0 },
        }
    }
    pub fn cancel(&mut self) -> Result<(), ErrorKind> {
        match self.state {
            State::Planned | State::Cancelled => {
                self.state = State::Cancelled;
                Ok(())
            }
            _ => Err(ErrorKind::State),
        }
    }
    pub fn apply(
        &mut self,
        current: &RevisionId,
        bytes: &[u8],
    ) -> Result<InstalledReceipt, ErrorKind> {
        self.verify(current, bytes, State::Planned)
    }
    pub fn recover(
        &mut self,
        current: &RevisionId,
        bytes: &[u8],
    ) -> Result<InstalledReceipt, ErrorKind> {
        self.verify(current, bytes, State::RecoveryRequired)
    }
    fn verify(
        &mut self,
        current: &RevisionId,
        bytes: &[u8],
        expected: State,
    ) -> Result<InstalledReceipt, ErrorKind> {
        if !self.inspect().fixture_verification {
            return Err(ErrorKind::Unsupported);
        }
        if current != &self.lock.intent.base {
            return Err(ErrorKind::Stale);
        }
        if self.state != expected && self.state != State::FixtureVerified {
            return Err(ErrorKind::State);
        }
        if bytes.len() as u64 != self.lock.artifact.bytes()
            || format!("{:x}", Sha1::digest(bytes)) != self.lock.artifact.expected_sha1()
        {
            if self.receipt.is_none() {
                self.state = State::RecoveryRequired;
            }
            return Err(ErrorKind::Integrity);
        }
        let receipt = InstalledReceipt {
            lock: self.lock.clone(),
            sha256: crate::platform::sha256(bytes),
        };
        if self.receipt.as_ref().is_some_and(|old| old != &receipt) {
            return Err(ErrorKind::Integrity);
        }
        self.receipt = Some(receipt.clone());
        self.state = State::FixtureVerified;
        Ok(receipt)
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
