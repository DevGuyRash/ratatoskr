//! The refusals a bridge leaves in its log (PRD §17.6).

/// How many refusals that begin with `said` name `id`, a space or a registration.
pub fn refusals(id: impl std::fmt::Display, said: &str) -> usize {
    let id = id.to_string();
    let logged = rtk_testkit::logged();
    let refused = logged.iter().filter(|row| {
        row["event"] == "refused"
            && row["sentence"]
                .as_str()
                .is_some_and(|sentence| sentence.starts_with(said))
            && row["fields"]
                .as_object()
                .is_some_and(|fields| fields.values().any(|v| *v == id))
    });
    refused.count()
}
