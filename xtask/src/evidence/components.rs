//! PRD §25 B2 and B4: which component of a release shows what. Every component has its own version
//! line, so a reader needs to know which evidence belongs to which: the gateway's covers `reach.r1`
//! and its instruction pages and names the builds it was rehearsed against, the calls component's
//! covers hidden speaking, and the core's covers the rest, `reach.r0` and `reach.r2` among it.
use super::{BTreeMap, Path, PathBuf, RunOutcome, Serialize, read_records};
use crate::{inventory::Metadata, package, supply};
use rtk_labels::evidence::ResultTarget;
use std::collections::BTreeSet;

#[derive(Serialize)]
struct Component<'a> {
    name: &'static str,
    version: &'a str,
    programs: Vec<Built>,
    /// The capabilities this component's evidence is about.
    /// Broker, daemon and library serve the core's together, so each lists all of them.
    covers: BTreeSet<&'static str>,
    runs: Vec<Run>,
}
#[derive(Serialize)]
struct Built {
    file: String,
    sha256: String,
    /// The manifest published for exactly this program.
    evidence: String,
    /// What that manifest is bound to. The gateway's names its broker and endpoint.
    configuration: String,
}
/// One case about a covered capability. A test program's result is no evidence for a released
/// program, so each names the build it ran on.
#[derive(Clone, Serialize)]
struct Run {
    capability: String,
    case: String,
    outcome: RunOutcome,
    build: String,
    released: bool,
    configuration: String,
}

/// Write `components-evidence.json` beside the manifests. `binaries` are the audited programs.
pub fn publish(metadata: &Metadata, binaries: &[PathBuf], results: &Path) -> Result<(), String> {
    let mut built = BTreeMap::new();
    for binary in binaries {
        let file = binary.file_name().unwrap_or_default().to_string_lossy();
        let bytes = std::fs::read(binary).map_err(|e| format!("{}: {e}", binary.display()))?;
        built.insert(
            file.clone().into_owned(),
            Built {
                sha256: supply::digest(&bytes),
                evidence: format!("{file}-evidence.json"),
                configuration: super::release_configuration(&super::release_envelope(), binary)?,
                file: file.into_owned(),
            },
        );
    }
    let mut runs = Vec::new();
    let scopes = results.join("capability-runs");
    if scopes.is_dir() {
        for scope in std::fs::read_dir(scopes).map_err(|e| e.to_string())? {
            for record in read_records(&scope.map_err(|e| e.to_string())?.path(), false)? {
                let run = record.run();
                let ResultTarget::Capability(capability) = &run.target else {
                    continue;
                };
                let build = supply::hex(&run.build_hash);
                runs.push(Run {
                    capability: capability.to_string(),
                    case: run.case.clone(),
                    outcome: run.outcome,
                    released: false,
                    build,
                    configuration: run.configuration.clone(),
                });
            }
        }
    }
    runs.sort_by(|a, b| {
        (&a.capability, &a.case, &a.build).cmp(&(&b.capability, &b.case, &b.build))
    });
    let elsewhere: BTreeSet<_> = package::COMPONENTS
        .iter()
        .flat_map(|component| component.capabilities)
        .copied()
        .collect();
    let mut components = Vec::new();
    for component in package::COMPONENTS {
        let covers: BTreeSet<_> = if component.capabilities.is_empty() {
            rtk_types::capabilities::all()
                .filter(|definition| !definition.is_withdrawn())
                .map(|definition| definition.id())
                .filter(|id| !elsewhere.contains(id))
                .collect()
        } else {
            component.capabilities.iter().copied().collect()
        };
        let programs: Vec<_> = component
            .programs()
            .filter_map(|program| built.remove(&program.file_name()))
            .collect();
        let observations = runs
            .iter()
            .filter(|run| covers.contains(run.capability.as_str()))
            .cloned()
            .map(|mut run| {
                run.released = programs
                    .iter()
                    .any(|p| p.sha256 == run.build && p.configuration == run.configuration);
                run
            })
            .collect();
        components.push(Component {
            name: component.name,
            version: package::version(metadata, component)?,
            programs,
            runs: observations,
            covers,
        });
    }
    std::fs::write(
        results.join("components-evidence.json"),
        serde_json::to_vec_pretty(&components).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
