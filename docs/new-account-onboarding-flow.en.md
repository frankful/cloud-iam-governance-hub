# New account onboarding flow (sync → baseline → MR → sync, 2026-12-02)

This document is the English counterpart of section 12 in `deploy-v1.0.0.md`
(the Chinese deployment guide). The Mermaid diagram and logic are identical;
only comments and wording are in English.

After adding a new AWS account, follow these four steps. Each step's output is
the next step's input. **Step 4 is not optional** — it closes the
merge → apply → sync window.

```mermaid
flowchart LR
    A["1 Sync<br/>collect AWS snapshot, run A"] --> B["2 Baseline<br/>generate full .tf from run A"]
    B --> C["3 Publish MR<br/>merge → CI apply → close"]
    C --> D["4 Sync<br/>run B succeeds → closed loop"]

    C -. "on publish" .-> E["OPEN<br/>file reservation held"]
    E -->|"MR merged"| F["MERGED<br/>pending confirmation"]
    F -->|"sync 2 succeeds"| G["RELEASED<br/>window closed"]
    D -.-> G
```

**Step-by-step responsibilities:**

1. **Sync 1**: Collect the new account's AWS state and land one successful
   sync run (run A). This is the input for everything downstream (UI:
   "Sync management → Sync now", or
   `POST /api/v1/aws/account-configs/:id/sync`).
2. **Baseline**: The preview job generates the full `.tf` set from the
   **latest successful sync run** (content fingerprint, issue count).
   This step is read-only and takes no reservations.
3. **Publish MR**: Triggered manually by an admin
   (`BaselinePublishService.Create`). On publish, the files involved are
   reserved as **OPEN** (blocking tickets from touching the same file;
   baselines get a 72h TTL auto-release). The MR carries only files whose
   content differs from `main`; if everything matches, no PR is opened
   (`finishUnchanged`). After merge, the reservation is **not** released
   immediately — it moves to **MERGED** and stays pending, because a PR merge
   does not mean AWS has converged yet; CI apply callback / polling close
   comes next.
4. **Sync 2**: run B succeeding means the inventory is confirmed to reflect
   the post-merge state. The sync service releases all MERGED reservations
   for that account inline in `SQLAWSSyncRunRepository.Finish`
   (`aws_sync_run_service.go`), closing the merge → apply → sync window,
   and persists the post-apply inventory snapshot.

**Key semantics (do not treat step 4 as a redundant repeat sync):**

- **A failed sync 2 does not release**: the inventory is still stale, so the
   reservation keeps blocking new publishes of the same file — this prevents
   stacking changes before the apply result is confirmed. The next successful
   sync releases it automatically.
- **Only OPEN blocks**: conflict checks look only at `status = 'OPEN'`; during
   the MERGED hold the file is readable but no new publish of the same file
   is accepted.
- **Baseline reservations have a 72h TTL** (`SweepBaselineExpired`); ticket
   reservations have **no TTL** and must be released manually if stuck.
- **Idempotency key**: baseline publication `(account, sync_run_id)` —
   clicking publish twice on the same run will not open a second MR.
- **MERGED reservations have exactly one release site** (`Finish`). Before
   2026-12-02 there was an equivalent `ReleaseMergedForAccount` method with
   no callers; it was removed. When changing release semantics, edit `Finish`
   only — do not create a second copy.
