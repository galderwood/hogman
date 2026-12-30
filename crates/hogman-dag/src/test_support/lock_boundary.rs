//! Pure-`std` workspace `Cargo.lock` dependency-graph parser and crate-boundary assertion helpers
//! (`S1` / `RT-15`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

#[derive(Debug, Default, Clone)]
struct LockPkg {
    has_source: bool,
    deps: Vec<String>,
}

/// Parsed package dependency graph from workspace `Cargo.lock`.
#[derive(Debug, Clone)]
pub struct LockGraph {
    packages: BTreeMap<String, LockPkg>,
}

impl LockGraph {
    /// Loads and parses `<workspace_root>/Cargo.lock` starting from a crate's `CARGO_MANIFEST_DIR`.
    ///
    /// Returns `None` when `Cargo.lock` is absent (e.g. a relocated test binary executed outside a
    /// source checkout).
    pub fn from_manifest_dir(manifest_dir: impl AsRef<Path>) -> Option<Self> {
        let manifest_dir = manifest_dir.as_ref();
        let workspace_root = manifest_dir.parent().and_then(Path::parent)?;
        let lock_path = workspace_root.join("Cargo.lock");
        if !lock_path.is_file() {
            return None;
        }
        let lock_src = std::fs::read_to_string(&lock_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", lock_path.display()));
        Some(Self::parse(&lock_src))
    }

    /// Parses raw `Cargo.lock` TOML text into a [`LockGraph`].
    pub fn parse(lock_src: &str) -> Self {
        let mut packages: BTreeMap<String, LockPkg> = BTreeMap::new();
        let mut cur_name: Option<String> = None;
        let mut cur_pkg = LockPkg::default();
        let mut in_deps_array = false;

        let flush = |packages: &mut BTreeMap<String, LockPkg>,
                     cur_name: &mut Option<String>,
                     cur_pkg: &mut LockPkg| {
            if let Some(name) = cur_name.take() {
                let entry = packages.entry(name).or_default();
                entry.has_source |= cur_pkg.has_source;
                entry.deps.append(&mut cur_pkg.deps);
            }
            *cur_pkg = LockPkg::default();
        };

        for raw_line in lock_src.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(&mut packages, &mut cur_name, &mut cur_pkg);
                in_deps_array = false;
                continue;
            }
            if in_deps_array {
                if line == "]" {
                    in_deps_array = false;
                    continue;
                }
                if let Some(quoted) = line.strip_prefix('"')
                    && let Some(end) = quoted.find('"')
                    && let Some(dep_name) = quoted[..end].split_whitespace().next()
                {
                    cur_pkg.deps.push(dep_name.to_owned());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("name = \"")
                && let Some(end) = rest.find('"')
            {
                cur_name = Some(rest[..end].to_owned());
            } else if line.starts_with("source = ") {
                cur_pkg.has_source = true;
            } else if line.starts_with("dependencies = [") {
                if line.ends_with(']') {
                    for part in line.split('"').skip(1).step_by(2) {
                        if let Some(dep_name) = part.split_whitespace().next() {
                            cur_pkg.deps.push(dep_name.to_owned());
                        }
                    }
                } else {
                    in_deps_array = true;
                }
            }
        }
        flush(&mut packages, &mut cur_name, &mut cur_pkg);

        Self { packages }
    }

    /// Returns `true` if `pkg` exists in `Cargo.lock`.
    pub fn contains_package(&self, pkg: &str) -> bool {
        self.packages.contains_key(pkg)
    }

    /// Returns `true` if `pkg` is a local workspace / patched crate (no external `source = ...`
    /// field in `Cargo.lock`, or uses the `hogman-` prefix).
    pub fn is_workspace_package(&self, pkg: &str) -> bool {
        self.packages.get(pkg).is_some_and(|p| !p.has_source) || pkg.starts_with("hogman-")
    }

    /// Returns the set of direct dependency names recorded for `root` in `Cargo.lock`.
    pub fn direct_deps(&self, root: &str) -> BTreeSet<String> {
        let pkg = self
            .packages
            .get(root)
            .unwrap_or_else(|| panic!("Cargo.lock must contain package '{root}'"));
        pkg.deps.iter().cloned().collect()
    }

    /// Computes the full transitive dependency closure of `root` (including `root`) via BFS.
    pub fn transitive_closure(&self, root: &str) -> BTreeSet<String> {
        assert!(
            self.packages.contains_key(root),
            "Cargo.lock must contain package '{root}'"
        );
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        visited.insert(root.to_owned());
        queue.push_back(root.to_owned());
        while let Some(pkg_name) = queue.pop_front() {
            if let Some(pkg) = self.packages.get(&pkg_name) {
                for dep in &pkg.deps {
                    if visited.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }
        visited
    }

    /// Returns every local workspace crate (including local path patches and `hogman-*` crates)
    /// reachable transitively from `root`.
    pub fn transitive_workspace_crates(&self, root: &str) -> BTreeSet<String> {
        self.transitive_closure(root)
            .into_iter()
            .filter(|pkg| self.is_workspace_package(pkg))
            .collect()
    }

    /// Asserts that every workspace crate reachable transitively from `root` is present in
    /// `allowed`.
    pub fn assert_workspace_allowlist(&self, root: &str, allowed: &[&str]) {
        let allowed_set: BTreeSet<&str> = allowed.iter().copied().collect();
        for pkg_name in self.transitive_workspace_crates(root) {
            assert!(
                allowed_set.contains(pkg_name.as_str()),
                "crate-boundary violation: '{root}' transitively depends on disallowed workspace crate '{pkg_name}'"
            );
        }
    }

    /// Asserts that every direct workspace dependency of `root` is present in `allowed`.
    pub fn assert_direct_workspace_allowlist(&self, root: &str, allowed: &[&str]) {
        let allowed_set: BTreeSet<&str> = allowed.iter().copied().collect();
        for dep in self.direct_deps(root) {
            if self.is_workspace_package(&dep) {
                assert!(
                    allowed_set.contains(dep.as_str()),
                    "crate-boundary violation: '{root}' directly depends on disallowed workspace crate '{dep}'"
                );
            }
        }
    }

    /// Asserts that none of `forbidden` appears in `root`'s direct dependencies in `Cargo.lock`.
    pub fn assert_forbidden_direct(&self, root: &str, forbidden: &[&str]) {
        let direct = self.direct_deps(root);
        for denied in forbidden {
            assert!(
                !direct.contains(*denied),
                "crate-boundary violation: '{root}' directly depends on forbidden crate '{denied}' in Cargo.lock"
            );
        }
    }

    /// Asserts that none of `forbidden` appears anywhere in `root`'s transitive closure in
    /// `Cargo.lock`.
    pub fn assert_forbidden_transitive(&self, root: &str, forbidden: &[&str]) {
        let closure = self.transitive_closure(root);
        for denied in forbidden {
            assert!(
                !closure.contains(*denied),
                "crate-boundary violation: '{root}' transitively pulls in forbidden crate '{denied}'"
            );
        }
    }

    /// Reads `<manifest_dir>/Cargo.toml`, strips `#` comments, and asserts none of `forbidden`
    /// appears as a dependency reference in the manifest.
    pub fn assert_forbidden_in_cargo_toml(manifest_dir: impl AsRef<Path>, forbidden: &[&str]) {
        let toml_path = manifest_dir.as_ref().join("Cargo.toml");
        let raw_toml = std::fs::read_to_string(&toml_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", toml_path.display()));
        let stripped: String = raw_toml
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        for denied in forbidden {
            assert!(
                !stripped.contains(&format!("{denied} "))
                    && !stripped.contains(&format!("{denied}.workspace"))
                    && !stripped.contains(&format!("{denied}="))
                    && !stripped.contains(&format!("\"{denied}\"")),
                "crate-boundary violation: {} directly references forbidden crate '{denied}'",
                toml_path.display()
            );
        }
    }
}
