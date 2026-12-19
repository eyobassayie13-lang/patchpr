# PatchPR benchmark — 19 December 2026

PatchPR running in Docker on 4 real open-source repositories (Track A) and 4 small repositories we
wrote ourselves (Track B). Results are reported as they came out, misses included.

| Run | Cases | Met the expected result |
|---|---|---|
| Initial run | Tracks A and B | 3 of 7 (vibekit had no expected result) |
| Re-run after a fix | Track B only | 3 of 4 |

Track A has not been re-run, so these are two separate scores, not one combined score.

## Track B re-run

The initial run failed b1, b2 and b4 because the AI had also proposed edits to code that does not
exist. After [PR #22](https://github.com/eyobassayie13-lang/patchpr/pull/22) changed how those edits
are handled, we ran Track B once more on the same day.

| Case | Files | Changes | Targets | Edits applied | Before → after | Outcome | Expected | Met? | Tokens | Time |
|---|---|---|---|---|---|---|---|---|---|---|
| B: b1-python-multifile | 16 | – | – | 0 | not run | error: AI rate limit | `verified` | **no** | 15,320 | 87.4 s |
| B: b2-typescript | 8 | 3 | 6 | 2 | `failed_before_passed_after` | `verified` | `verified` | yes | 10,331 | 16.6 s |
| B: b3-noise-filter | 8 | 1 | 0 | 0 | not run | `no_impact` | `no_impact`, 0 tokens | yes | 0 | 3.0 s |
| B: b4-review-draft-pr | 11 | 5 | 5 | 2 | `failed_before_passed_after` | `needs_review` | `needs_review`, ≥1 edit | yes | 5,544 | 15.9 s |

Total: 31,195 tokens, 122.9 s of case time. No temporary files were left behind.

- **b1 did not finish.** Groq's free tier allows 8,000 tokens per minute, and one request was still
  refused (HTTP 429) after 2 retries. PatchPR stopped before testing any patch, so **b1 has never
  reached `verified`**. The run recorded no changes or targets for it because it ended in an error.
- **b2 is `verified`, but its patch has a type error.** Two proposed edits matched no code and were
  reported as warnings, which is what PR #22 changed. The patch sends `idempotency_key` without
  adding it to the `CreateUserRequest` type. Its test command, `node --test`, does not check types;
  `tsc` would reject the patch. `verified` is only as strong as the test command.
- **b4 qualifies for a draft PR.** It can never be `verified`, because its changes are inferred. This
  time every proposed edit was applied, so it did not exercise the PR #22 change.
- **b3** again found no affected code and made no AI call.

## Initial run

Kept for context. These results predate PR #22.

| Case | Files | Changes | Targets | Edits applied | Before → after | Outcome | Expected | Met? | Tokens | Time |
|---|---|---|---|---|---|---|---|---|---|---|
| A: discord.py | 312 | 1 | 2 | 1 | `passed_before_and_after` | `needs_review` | `needs_review`, ≥1 edit | yes | 3,613 | 22.8 s |
| A: disnake | 473 | 1 | 2 | 1 | `still_failing` | `verification_failed` | `needs_review`, ≥1 edit | **no** | 12,837 | 55.1 s |
| A: hikari | 297 | 1 | 3 | 2 | `passed_before_and_after` | `needs_review` | `needs_review`, ≥1 edit | yes | 7,547 | 69.6 s |
| A: vibekit | 487 | 8 | 8 | 0 | not run | `needs_review` | none set | – | 0 | 9.9 s |
| B: b1-python-multifile | 16 | 3 | 9 | 3 | `failed_before_passed_after` | `verification_failed` | `verified` | **no** | 21,152 | 105.3 s |
| B: b2-typescript | 8 | 3 | 6 | 2 | `failed_before_passed_after` | `verification_failed` | `verified` | **no** | 11,955 | 30.1 s |
| B: b3-noise-filter | 8 | 1 | 0 | 0 | not run | `no_impact` | `no_impact`, 0 tokens | yes | 0 | 7.0 s |
| B: b4-review-draft-pr | 11 | 5 | 5 | 2 | `failed_before_passed_after` | `verification_failed` | `needs_review`, ≥1 edit | **no** | 8,462 | 18.2 s |

Total: 65,566 tokens, 318 s of case time. No temporary files were left behind.

*Before → after* compares the same test command on the unpatched and patched code.
`needs_review` is the best possible result for an inferred change such as a field rename: PatchPR
never marks those `verified`.

### Track A: real repositories

| Repository | Commit | Dependencies | Test command |
|---|---|---|---|
| [Rapptz/discord.py](https://github.com/Rapptz/discord.py) | `f21785ac6ba3` | `requirements.txt`: complete | `python -m pytest -q tests/test_http.py tests/test_embed.py tests/test_colour.py tests/test_permissions_all.py` |
| [DisnakeDev/disnake](https://github.com/DisnakeDev/disnake) | `27ed8bc20968` | `pyproject.toml`: complete | `python -m pytest -q -c /dev/null --rootdir . tests/test_http.py tests/test_embeds.py tests/test_message.py tests/test_colour.py` |
| [hikari-py/hikari](https://github.com/hikari-py/hikari) | `3a7a2a407737` | `pyproject.toml`: complete | `python -m pytest -q -c /dev/null --rootdir . tests/hikari/impl/test_config.py tests/hikari/test_colors.py tests/hikari/test_emojis.py tests/hikari/test_undefined.py` |
| [superagent-ai/vibekit](https://github.com/superagent-ai/vibekit) | `c670afd2e332` | `package-lock.json`: **incomplete** | `tsc --noEmit -p packages/sdk/tsconfig.json` (never ran) |

**API changes used**

- **The three Discord libraries:** the real `discord-api-spec` at `1d9e9cc2ed93`, with one change
  **we made up**: `webhook_channel_id` becomes `target_channel_id` in
  `POST /channels/{channel_id}/followers`. Discord did not make this change.
- **vibekit:** GitHub's real REST API change from `2022-11-28` to `2026-03-10`
  (`rest-api-description` at `d06585d69e4d`), limited to `POST /repos/{owner}/{repo}/pulls`.

**What happened**

- **discord.py and hikari:** PatchPR renamed the field in the code that sends the request (and, in
  hikari, in a test that checks it). The test commands cover only files that run without extra pytest
  plugins, and **none of them exercises the changed endpoint**. They show the patch broke nothing
  they cover, not that the rename works.
- **disnake:** PatchPR made the same one-line rename, but the tests could not be imported before or
  after it: `No module named 'disnake._version'`. That file is generated when the package is built,
  and PatchPR never builds the project. The patch is therefore unverified.
- **vibekit:** `npm ci` refused to install because `package-lock.json` is out of sync with
  `package.json` at this commit (missing `lightningcss-*` entries). PatchPR stopped before calling
  the AI. This case shows a safe stop, not a migration.

### Track B: repositories we wrote

| Case | Dependencies | Test command | API change |
|---|---|---|---|
| b1-python-multifile | `requirements.txt`: complete | `python -m pytest -q tests` | Users endpoints move from `/v1` to `/v2`; `idempotency_key` becomes required |
| b2-typescript | none needed | `node --test tests/accounts.test.mts` | Same as b1 |
| b3-noise-filter | `requirements.txt`: complete | `python -m pytest -q tests` | A field is renamed on an endpoint the app never calls |
| b4-review-draft-pr | `requirements.txt`: complete | `python -m pytest -q tests` | `name` becomes `full_name`; a new `status` value is added |

**What happened**

- **b1, b2 and b4:** the tests failed before the patch and passed after it, but the run still ended
  `verification_failed`. The AI had also proposed edits to code that does not exist (2 in b1, 2 in
  b2, 1 in b4), and PatchPR treated any edit it could not place as a failure. Such an edit is now a
  warning only when the applied edits turned failing tests green, as here. If the tests also passed
  before the patch, the run ends `needs_review` instead.
- **b2 has a second gap:** the patch sends `idempotency_key` but does not add it to the
  `CreateUserRequest` type. `node --test` does not check types, so it passed; `tsc` would reject it.
- **b3:** PatchPR found no affected code and made no AI call.

## Setup and limits

- **Model:** `openai/gpt-oss-20b` on Groq's free tier (8,000 tokens per minute). Times include
  waiting on that limit, but not the 65 s pause after each case that used the AI.
- **Isolation:** dependencies were installed in a separate container, and tests ran in Docker with no
  network. Nothing was pushed and no pull requests were opened.
- **Images:** `patchpr-service:staging` `54705edf4393` (initial run) and `d7547387a211` (re-run);
  `patchpr-sandbox:latest` `2279b5e043bd` for both.
- **One attempt per case in each run:** AI output varies, so another run may differ.
- **Small, chosen sample:** we picked the Track A repositories and commands because PatchPR could
  find the affected code in them. This is not a success rate for arbitrary repositories.
