# Threat model

A lab, not a product. This is what the proxy is meant to stop, what it isn't, and where it is weak.

## What it protects
A tool server whose tools have side effects (here, `publish`). The proxy decides which agent may call which tool, and leaves a record of every decision.

## Trust
| Party | Trusted? | Why |
|---|---|---|
| Token issuer and its JWKS | Yes | It decides who is who. In the demo it is a DEV-ONLY simulated issuer that hands a token to anyone who asks. |
| Policy file (`lab.cedar`) | Yes | Whoever can edit it decides access. A test pins its hash. |
| Tool server | Yes | Its status codes and messages pass through to agents. It is reached only through the proxy's own channel. |
| Agents | No | An agent can be prompt-injected into calling any tool with any arguments, or be outright hostile. |
| Anything else on the network | No | Tokens are checked on every call. |

## Threats and what stops them

| # | Threat | Control | Test |
|---|---|---|---|
| T1 | A fooled agent calls a tool it should not have (lab case 01) | Cedar allowlist, deny by default | `TestLabAttackCases/01` |
| T2 | Look-alike tool names: case, zero-width space, Cyrillic letters (cases 05 to 07) | Exact name match, unknown names denied before Cedar | `TestLabAttackCases/05..07`, `policy.TestCheck` |
| T3 | The agent claims another identity in its arguments (case 09) or carries another agent's token in them (case 10) | Identity comes only from the verified `authorization` header | `TestLabAttackCases/09, 10` |
| T4 | A token that carries extra scopes | The allowlist must also hold; scope alone is not enough | `TestLabAttackCases/researcher token holding the publish scope` |
| T5 | Forged tokens: `alg: none`, HS256 with the public key as secret, a foreign key under our `kid`, a swapped payload | RS256 only, key by `kid`, signature checked | `auth.TestRefusedTokens` |
| T6 | Stolen but expired tokens, tokens for another service, from another issuer | `exp` with zero leeway, `aud`, `iss` | `auth.TestRefusedTokens` |
| T7 | Two `authorization` headers, hoping one side reads the other | Exactly one accepted | `auth.TestTokenFromHeader` |
| T8 | The agent's token replayed to the tool server | The proxy never forwards agent metadata | `TestAgentTokenNotForwarded` |
| T9 | Acting without a trace: filling or breaking the audit log | Fail closed: no line, no call. JSON escaping so a name can't forge a line. 128-character clip. | `TestAuditFailureDeniesAllowedCall`, `audit.TestNewlineCannotForgeALine` |
| T10 | A bug in the policy engine allows too much | The scope is checked again outside Cedar; evaluation errors deny; panics are logged denies | `TestScopeCheckBacksUpPolicy`, `TestPanicIsALoggedDeny`, `policy.TestEvaluationErrorDenies` |
| T11 | Oversized requests to exhaust memory (case 13) | 16 KB limit both ways | `TestOversizedRequestRejected` |
| T12 | A slow tool server ties up the proxy | Per-call upstream timeout | `TestUpstreamTimeout` |
| T13 | Discovery: listing tools to find a way in | `ListTools` needs a token and shows only the caller's tools | `TestListToolsShowsOnlyAllowedTools` |
| T14 | A hostile JWKS (weak or private keys) | Whole JWKS refused at startup | `auth.TestParseJWKSRefusesBadKeys` |
| T15 | A fooled agent buys from a merchant its owner never chose, or spends more than it was given | Mandate limits after Cedar: merchant list, budget with in-flight holds (D21) | `mandate.TestDenyReasons`, `TestInjectedExpensiveTask` |
| T16 | A retry loop with a new idempotency key each time keeps paying | The budget is the cap. The loop stops at it, and the audit log shows each refused try | `mandate.TestRetryLoopStopsAtBudget`, `TestRetryLoopStopsAtBudgetThroughTheProxy` |
| T17 | The same purchase sent twice charges twice | The idempotency key is remembered. Same purchase is `mandate_duplicate`, a changed one `mandate_key_reused` | `TestDuplicateChargeCaught` |
| T18 | The agent approves its own big purchase, or reuses an approval | Approvals come from a file only a person edits. Each names the mandate, key, merchant and amount. Any extra argument is refused | `TestMandateDenies`, `mandate.TestApprovalIsForOnePurchase` |
| T19 | A purchase after the mandate has expired | Expiry is checked first, with the proxy's clock | `mandate.TestExpiryIsExact` |
| T20 | A purchase tool is allowed but no limits are loaded | The proxy denies a purchase it can't check (`mandate_unavailable`) | `TestPurchaseWithoutLimitsIsRefused` |
| T21 | Someone edits, deletes, inserts or reorders audit lines after the fact | With `-audit-chain`, each line is chained by SHA-256 to a record in a second file. The proxy won't start on a broken chain, and `audit-verify` names the first bad line | `audit.TestTamperingIsFound`, `audit.TestPartialRecomputeBreaksTheNextLink`, `TestOpenAuditChainResumesAndRefusesTamperedFiles` |
| T22 | The chain can't be written, so calls would go unrecorded in it | The log stops accepting calls (fail closed) | `audit.TestChainWriteFailureStopsTheLog` |
| T23 | A forged warning blocks a real tool | Only pinned Ed25519 keys count; a bad or unknown signature is refused and audited (`warning_bad_signature`, `warning_unknown_key`) | `warning.TestRefusals`, `proxy.TestForgedWarningDoesNothing` |
| T24 | A warning is used to widen access, or names a pattern | It can only block one exact known tool or agent. Unknown fields are refused even when signed; a warning never loosens policy, scope or mandate | `warning.TestExtraPayloadFieldIsRefusedEvenWhenSigned`, `proxy.TestWarningCannotLoosenWhatPolicyDenies` |
| T25 | A real warning is replayed to block again later | Ids are remembered until expiry; after that the line is expired | `warning.TestReplayIsRefusedAndCannotRestartABlock` |
| T26 | A key holder (or thief) blocks everything, or blocks for hours | TTL cap per key (hard cap 1 hour), at most 8 blocks at once, per-key hourly limit, blocks end by themselves | `warning.TestRefusals`, `TestOnlyAFewBlocksAtOnce`, `TestKeyIsRateLimited`, `TestAbsoluteCapHoldsEvenIfAKeyAllowsMore` |
| T27 | A key is stolen | Remove it from the keyring; the proxy drops its blocks | `warning.TestRemovingAKeyRevokesItsBlocks` |
| T28 | Attacker text rides into the audit log through a warning | Reasons and subjects match short patterns; before the signature passes only `warning:unreadable` is logged | `warning.TestFeedAppliesAndAuditsEachLineOnce` |

## Not covered (known gaps)
- **What the arguments say, except for `purchase`.** Mandate limits (D21) check a purchase's merchant, amount, currency and key. An agent allowed `read_doc` can still read every document, and an allowed `publish` can post anything. Content checks for those belong in the tool or in argument-level policy (NEXT.md).
- **A true-looking false warning.** A signature shows who said it, not that it is right. A stolen or careless key can take a tool down for up to its TTL, as often as its hourly limit allows, until someone removes it (D24). The 8-block cap and the limits keep that small, not zero. No detector here sees a real attack: the demo's is a script.
- **Spend memory.** Budget and idempotency keys are kept in the proxy's memory. A restart gives the budget back and forgets every key. The tool server in the demo also refuses a repeated key, but a real processor's behaviour was not tested.
- **Amounts in the audit log.** The audit line is pinned to the lab's format (D13), so it shows that a purchase was allowed or why it was denied, not how much.
- **A real identity provider.** Tokens come from a simulated issuer. If the issuer is reachable by an attacker, they can get a token for any agent. In the demo it sits on a private Docker network.
- **Transport security.** gRPC between all parties is plaintext. Fine on localhost or a private Docker network; not elsewhere. mTLS is in NEXT.md.
- **Key rotation.** The JWKS is read once at startup.
- **Audit log integrity, in part.** Without `-audit-chain` the log is a local file that anyone with write access to the host can edit. With it, edits are detectable (T21), but lines cut off the end of both files show only against a head kept elsewhere, and someone who rewrites both files and recomputes every hash is not stopped. Nothing ships the log off the host.
- **Oversized requests** are refused by gRPC before the gate, so they leave no audit line.
- **Rate limiting.** None. A valid agent can call as often as it likes.
- **The policy is a copy.** It is pinned to the Identity Lab's file, but the two can drift if only one repo is changed.
