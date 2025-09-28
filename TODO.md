## Authscale: "Continue with device" — Design & Implementation Plan

### Goals
- Reuse the existing passkey PoC as-is; do not modify or break current flows.
- Leverage the same Appwrite custom token used by the PoC to authenticate a second device.
- Enable a logged-in session to approve login for a new device via QR scan or short code.
- Use Appwrite Database as short-lived (instant) memory and Appwrite Realtime for instant signaling.
- Ensure security: single-use, short TTL, auditable, and resistant to token interception.

### Non‑Goals
- Replacing the passkey flow or changing current token minting mechanics.
- Multi-account device management or persistent device trust beyond first login.

## High-Level Architecture
- **New Device (Unauthenticated):** Requests a "link session" and receives `pairingId`, `shortCode`, and a `qrPayload`. Subscribes to status updates via Realtime on that link session document.
- **Logged-in Device (Authenticated):** User picks "Continue with device" and either scans QR or enters `shortCode`. After confirmation, it triggers server approval, which mints a custom token for the same user.
- **Backend (Functions + Database):**
  - Creates and stores a short‑lived link session document (status PENDING → AUTHORIZED → CONSUMED/EXPIRED).
  - On approval, writes an encrypted custom token (or deliverable proof) to the link session and flips status to AUTHORIZED.
  - New device consumes the token to create a normal Appwrite session (same as current PoC final step) and then the link session is cleaned up.

## Data Model (Appwrite Database)
Create collection `link_sessions` (ephemeral) with TTL cleanup.
- **Document ID**: `pairingId` (server-generated ULID), used by QR payload and Realtime subscription.
- **Attributes:**
  - `shortCode` (string): 8–10 chars (A–Z2–7 or digits), unique among PENDING. Used for manual entry.
  - `status` (enum): `PENDING | AUTHORIZED | CONSUMED | EXPIRED | REVOKED`.
  - `expiresAt` (datetime): 5 min from creation (collection TTL index auto-deletes).
  - `authorizedByUserId` (string, nullable): user approving the link.
  - `approvedAt` (datetime, nullable): server-set on approval.
  - `newDevicePublicKey` (string, nullable): Base64/hex; optional for end-to-end encryption.
  - `ciphertext` (string, nullable): encrypted custom token for the new device; cleared on consume.
  - `newDeviceMeta` (string JSON, optional): UA, platform, hints shown to approver.
  - `approvedDeviceMeta` (string JSON, optional): approver’s device info for audit.

- **Permissions:**
  - Writes: only via backend function (API key/service role).
  - Reads: public read allowed for each document if and only if token is encrypted (preferred). Otherwise, restrict read and use a function exchange (see Security). TTL keeps exposure short.

## Realtime Channels
- New device subscribes to document path: `databases.{dbId}.collections.{collectionId}.documents.{pairingId}`.
- Approval flips `status` and sets `ciphertext`; new device reacts instantly.

## Functions / API Endpoints
Implement as Appwrite Functions (HTTP callable), using server API key inside the function.

1) `POST /link/create` (public)
- Input: `{ newDevicePublicKey?: string, newDeviceMeta?: object }`.
- Action: Create `link_sessions` doc with `status=PENDING`, `pairingId` (doc id), `shortCode`, `expiresAt=now+5m`, store `newDevicePublicKey` & `newDeviceMeta`.
- Output: `{ pairingId, shortCode, qrPayload }` where `qrPayload` minimally encodes `{ pairingId }` (and optional display hints).

2) `POST /link/approve` (auth required)
- Input: `{ pairingId?: string, shortCode?: string, confirm: boolean }`.
- Action:
  - Resolve pending document by `pairingId` or `shortCode`, must be `PENDING` and not expired.
  - Associate `authorizedByUserId` from the current session user; set `approvedAt`.
  - Mint a custom token for that user using the exact same mechanism as the passkey PoC.
  - If `newDevicePublicKey` present: encrypt token (sealed box) → write `ciphertext` to doc and set `status=AUTHORIZED`.
  - Else (MVP fallback): write a random one-time `linkProof` to doc and store token server-side mapped to `pairingId` (not in DB). New device will exchange `linkProof` for token via `POST /link/exchange`.
- Output: `{ ok: true }`.

3) `POST /link/exchange` (public; used only if not encrypting)
- Input: `{ pairingId: string, linkProof: string }`.
- Action: Validate doc is `AUTHORIZED` and `linkProof` matches server-side memory; return the custom token then immediately revoke the proof; set `status=CONSUMED` and clear any temp data.
- Output: `{ token }`.

4) `POST /link/consume` (public)
- Input: `{ pairingId: string }`.
- Action: Mark `status=CONSUMED`, clear `ciphertext`, schedule deletion (or rely on TTL). Idempotent.
- Output: `{ ok: true }`.

## Client Flows

### New Device (Unauthenticated)
1. Call `/link/create` → receive `{ pairingId, shortCode, qrPayload }`.
2. Render QR (from `qrPayload`) and show `shortCode`.
3. Subscribe to Realtime for this document.
4. When `status` becomes `AUTHORIZED`:
   - If `ciphertext` present: decrypt with `newDevicePrivateKey` → `token`.
   - Else: call `/link/exchange` with `pairingId` + `linkProof`.
5. Use the existing PoC’s path to create a session from the custom token on this device.
6. Call `/link/consume` and navigate to the authenticated app.

### Logged-in Device (Approver)
1. User taps "Continue with device".
2. Either:
   - Scan QR → send `pairingId` to `/link/approve`.
   - Or enter `shortCode` → `/link/approve` resolves and approves.
3. Show a confirmation modal with new device hints (platform/UA) and a 5-min timeout.
4. On success: show brief confirmation and a button to revoke if needed.

## Security Considerations
- **Short TTLs:** `expiresAt = now + 5 minutes`; once `AUTHORIZED`, require consumption within ~30–60 seconds (enforced by separate `authorizedExpiresAt` optional).
- **Single-use:** On consumption, set `status=CONSUMED`, clear `ciphertext`, and depend on TTL to delete.
- **Proof-of-Possession (Recommended):** New device generates an ephemeral key pair and sends `newDevicePublicKey`. Approver encrypts token using sealed box (libsodium `crypto_box_seal`). Document can be readable by anyone, but only the holder of the private key can decrypt the token.
- **Manual Code Collisions:** Use 8–10 chars (A–Z2–7) and check uniqueness among PENDING docs. Regenerate on conflict.
- **Rate Limits:** Throttle `/link/create` and `/link/approve` per IP/user/device.
- **Permissions:** Only backend writes to documents; clients never write directly. Public read allowed only if using encryption; otherwise use `/link/exchange` and keep tokens server-side.
- **Auditing:** Store `authorizedByUserId`, `approvedAt`, and non-sensitive device hints. Log approvals and revocations.
- **Revocation:** Provide a "Cancel" action to set `status=REVOKED`; clients handle gracefully.

## QR and Code Payloads
- **QR payload (example):**
```json
{"pairingId":"01JF3Y...","v":1}
```
- **Short code:** 8–10 chars, case-insensitive. Shown with spacing for readability, e.g., `ABCD-EFG2`.

## Reuse of Existing PoC Mechanics
- Keep the passkey verification and custom token minting unchanged.
- The approval path calls the same token minting function used today in the PoC.
- The new device completes auth by calling the same "create session from custom token" client API already proven in the PoC.

## Implementation Plan (Phased)

### Phase 1 — MVP (shipping quickly)
- Create `link_sessions` collection with TTL and indexes (by `shortCode`, by `status`).
- Implement functions: `/link/create`, `/link/approve`, `/link/consume`.
- Start with the secure path:
  - Include `newDevicePublicKey` and encrypt the token to `ciphertext`.
  - If encryption is not ready, temporarily use `/link/exchange` with server-side memory and never store raw tokens in DB.
- Add basic UI flows on both devices with QR and code entry.
- Add E2E telemetry, logging, and minimal rate limits.

### Phase 2 — Hardening & UX polish
- Device metadata display and visual trust cues for approver.
- Better error states: expired, revoked, invalid code, already used.
- Enforce 60s window post-authorization.
- Add revocation and retry flows.
- Load tests for burst creation and approval.

### Phase 3 — Security & Observability Enhancements
- Stronger rate limits by IP/user; anomaly detection (multiple approvals per minute).
- Structured logs and metrics (approvals, time to authorize, failures).
- Optional: bind token issuance to the approver device session id for forensic trails.

## Edge Cases & Failure Handling
- **Expired link:** New device shows "Code expired" and offers to regenerate.
- **Already authorized/consumed:** Surface clear messages and recycling flows.
- **Wrong user approving:** Server ties token to the approver’s user; new device gets that user’s session intentionally. UX should warn if unexpected.
- **Network offline:** Polling fallback if Realtime unavailable.
- **Camera denied:** Fallback to manual code.

## Appwrite Setup Checklist
- Environment variables in functions: `APPWRITE_ENDPOINT`, `APPWRITE_PROJECT_ID`, `APPWRITE_API_KEY`.
- Database: create `link_sessions` collection, attributes, TTL index.
- Realtime: confirm client can subscribe to document events (public read if encrypting; otherwise use `/link/exchange`).
- Security: ensure only functions write to `link_sessions`.

## Test Plan
- Unit tests for code generation, TTL, state transitions, and encryption/decryption.
- Integration tests: end-to-end device link via QR and via code.
- Negative tests: invalid/expired code, double approval, late consumption.
- Load tests: sustained 50–100 links/minute, p95 time-to-authorize < 2s.

## Rollout
- Ship Phase 1 behind a feature flag.
- Dogfood internally, then gradually enable for a percentage of users.
- Monitor metrics and logs; iterate on Phase 2/3.

## Open Questions
- Do we need to support linking across projects/tenants? (Assumed no.)
- Minimum token TTL acceptable for client networking jitter? (Proposed 60s.)
- Should we store any device fingerprint beyond UA? (Likely no; privacy.)
