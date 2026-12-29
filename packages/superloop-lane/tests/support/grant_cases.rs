//! Exercise the same session list at verification and ordinary dispatch.

pub fn cases(owner: &std::path::Path) -> Vec<(std::path::PathBuf, Option<&'static str>)> {
    let absent = owner.join("missing");
    let broken = owner.join("broken");
    let link = owner.join("redirect");
    std::os::unix::fs::symlink(&absent, &broken).expect("broken grant");
    std::os::unix::fs::symlink("/usr", &link).expect("system alias");
    vec![
        (broken.clone(), Some("dangling")),
        (absent, None),
        (link, Some("system")),
        (broken.join("checkout"), Some("dangling")),
    ]
}
