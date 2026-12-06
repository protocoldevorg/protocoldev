# Protocol workspace guidance

Before changing a protocol interface, read the repository-level [`BRAND.md`](../BRAND.md) and the workspace's own README/design notes. Use the shared `packages/brand/tokens.css` file for application colors and typography; keep protocol-specific flow, labels, data, and diagrams accurate to that protocol.

Keep work scoped to the protocol workspace you own. Use a separate worktree when another session is actively changing the same workspace. Cross-workspace changes should be limited to shared brand, catalog, CI, or release infrastructure.

Do not mark a workspace `Ready for release` until its real flows work, its UI follows the shared brand system, and its build/tests/manual checks are recorded. The release workflow enforces this metadata gate. Do not mark it `Live` until its deployed public URL has passed the checks in [`RELEASES.md`](../RELEASES.md).
