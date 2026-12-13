---
id: "FND-002387"
type: "finding"
title: "FileStateStore trusts an existing state directory and follows symlinks for its counter files"
summary: "In bdk-dev src/shrincs/state.rs, FileStateStore::open trusts an existing directory without an owner or mode check, and opens <key>.state and <key>.tmp with symlink-following calls. Another user who can write the directory can reset a counter and cause one-time key reuse."
authors: [149037656]
agent:
  tool: "claude-code"
  model: "claude-opus-5-5"
  autonomy: "supervised"
  operator_reviewed: true
  protocol_version: "0.3.3"
created: "2026-12-13"
updated: "2026-12-13"
license: "MIT"
baseline: "R1"
pins:
  - pin: "PIN-R1-net-wallet"
    path: "src/shrincs/state.rs"
    blob: "f9e0144abb497ceb82b04d9596745247731502e6"
    lines: "252-258"
    symbol: "FileStateStore::open"
    permalink: "https://github.com/shrincsnet/bdk-dev/blob/88a2202a87c4cce92db474c5c0c4997ada2d4cab/src/shrincs/state.rs#L252-L258"
  - pin: "PIN-R1-net-wallet"
    path: "src/shrincs/state.rs"
    blob: "f9e0144abb497ceb82b04d9596745247731502e6"
    lines: "264-308"
    symbol: "FileStateStore::lock; read; write"
    permalink: "https://github.com/shrincsnet/bdk-dev/blob/88a2202a87c4cce92db474c5c0c4997ada2d4cab/src/shrincs/state.rs#L264-L308"
  - pin: "PIN-R1-net-wallet"
    path: "src/shrincs/state.rs"
    blob: "f9e0144abb497ceb82b04d9596745247731502e6"
    lines: "224-238"
    symbol: "FileStateStore docs"
    permalink: "https://github.com/shrincsnet/bdk-dev/blob/88a2202a87c4cce92db474c5c0c4997ada2d4cab/src/shrincs/state.rs#L224-L238"
links:
  - type: "about"
    target: "COD-net-wallet-file-state"
  - type: "about"
    target: "IMP-net-wallet"
  - type: "about"
    target: "FND-000264"
finding_type: "impl-bug"
claim: "Under the condition that the directory passed to FileStateStore::open already exists and is writable by a local account other than the signer's (for example a path under /tmp that another user created first, or a group-writable shared directory), that account can replace <key>.state with a file or symlink holding a lower next=N, or plant <key>.tmp as a symlink, and the signer will later read the lower counter and reuse one-time keys, contrary to the StateStore contract that a counter is never handed out twice (src/shrincs/state.rs L9-16). FileStateStore::open (L253-258) calls fs::create_dir_all and accepts an existing directory without checking its owner or mode; read uses File::open (L278) and write uses File::create on <key>.tmp (L300), both of which follow symlinks; new files and directories get the process umask's default permissions. Only the lock file is opened with create_new (O_EXCL), which refuses symlinks."
targets: ["PIN-R1-net-wallet", "COD-net-wallet-file-state"]
claimed_severity: "low"
severity_argument: "Low row of policy/severity.yaml: 'A deviation with no plausible path to a broken property; defence-in-depth suggestions.' With a typical setup (a directory under the signer's home, umask 022) other accounts can read the counters but cannot write the directory, and counters are not secret, so there is no attack path. The rollback path exists only if the operator points the store at a directory someone else can write, which is a configuration mistake, though the API neither refuses nor warns about it. The fix is defence in depth: create the directory 0700, refuse an existing one that is not owned by the current user or is group- or world-writable, and open files with O_NOFOLLOW (or create .tmp with create_new). Not informational because a reachable misconfiguration leads to state rollback without any warning."
assumptions:
  - "Unix-like host with more than one local account (or a process running as a different user) that can write the configured state directory."
  - "Standard POSIX semantics: open(2) without O_NOFOLLOW follows symlinks; rename(2) replaces the destination entry itself."
evidence: "Static reading at PIN-R1-net-wallet (shrincsnet/bdk-dev 88a2202a), src/shrincs/state.rs blob f9e0144a; nothing was built or run. (1) FileStateStore::open L253-258: fs::create_dir_all(dir) then stores the path; no metadata, owner or permission check, so an existing attacker-created directory is used as is. (2) lock L264-273: OpenOptions::new().write(true).create_new(true), that is O_CREAT|O_EXCL, which fails on any existing path including a symlink, so the lock is safe. (3) read L275-291: File::open(<key>.state) follows a symlink, so a planted symlink or replaced file supplies whatever next=N its owner chooses. (4) write L293-307: File::create(<key>.tmp) follows a symlink and truncates the target, then fs::rename moves the planted symlink into place as <key>.state, after which every read follows it. (5) No call sets a mode, so files are created 0666 minus umask and the directory 0777 minus umask. Attack, given write access to the directory: after the signer has used counters 0..k, replace <key>.state with a file containing next=0 (rename over it, or delete it and place a symlink); the next reserve returns 0 again and the signer signs a second message with leaf 0. The struct docs (L224-238) warn about backups, snapshots and copies rolling the counter back, but say nothing about directory ownership or permissions."
test_network: "none"
finder_confidence: 0.85
prior_art: "Searched merged findings, coverage notes and graveyard records for FileStateStore with symlink, umask, permission, multi-user and O_NOFOLLOW. FND-000264 (low) reports that plain files in an ordinary directory do not meet R1's storage rules in general; FND-000964, FND-001133 and FND-001208 cover locking, parsing and mark_exhausted races; FND-000160 covers the example's directory layout. None covers ownership or permission checks on an existing directory or symlink-following opens."
---

# FileStateStore trusts any existing state directory and follows symlinks

## Claim

If the directory given to `FileStateStore::open` already exists and another local account can write to it, that account can roll back a key's counter without the signer noticing. The signer then hands out the same one-time key again. The store never checks who owns the directory or what its permissions are, and it opens the counter files with calls that follow symlinks.

## What the code does (`src/shrincs/state.rs`, blob `f9e0144a`)

| Step | Code | Behaviour |
|---|---|---|
| Open | `fs::create_dir_all(dir)` (L254) | Creates the directory with default mode if missing; accepts an existing one silently |
| Lock | `OpenOptions::new().write(true).create_new(true)` (L266) | O_EXCL: refuses an existing path, including a symlink. Safe |
| Read | `File::open(<key>.state)` (L278) | Follows symlinks |
| Write | `File::create(<key>.tmp)` (L300), `fs::rename` to `<key>.state` (L304) | Follows a planted `.tmp` symlink and truncates its target, then moves the symlink into place |

No call sets a file mode, so files come out as 0666 minus umask and the directory as 0777 minus umask.

## Who can exploit it

Only someone who can write the state directory. In the usual setup (a directory in the signer's home, umask 022) nobody else can, and being able to read the counters reveals nothing secret. The risk comes from configuration: a path in `/tmp` that another user created first, a group-writable shared folder, or a container volume shared with another service. The API neither refuses nor warns about such a directory.

## Suggested hardening

- Create the directory with mode 0700, and refuse an existing one that the current user does not own or that is group- or world-writable.
- Open `.state` with `O_NOFOLLOW`, and create `.tmp` with `create_new` (or `O_NOFOLLOW`) after removing any stale one.
- Mention directory ownership and permissions in the `FileStateStore` docs next to the existing backup warning.

## Relation to other records

FND-000264 says plain files in an ordinary directory do not meet R1's state-storage rules in general. This finding is narrower: the store does not defend even the ordinary directory against other local users, through ownership checks or symlink handling.

Test network: none.
