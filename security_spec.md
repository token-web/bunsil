# Firestore Security Specification (Payload-First TDD)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` belongs to an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. Newly created `/lostItems/{itemId}` documents MUST start with `status == "보관중"`, cannot include `returnedAt`, and MUST use `request.time` for `createdAt` and `updatedAt`.
3. `name` (1..100 chars), `category` (1..50 chars), and `foundLocation` (1..120 chars) must be non-empty bounded strings.
4. `ownerId` and `createdAt` are immutable after creation.
5. Updates are strictly restricted to the `MarkReturned` transition from `status == "보관중"` to `status == "반환완료"`, changing only `["status", "updatedAt", "returnedAt"]` with server timestamps.
6. Once `status == "반환완료"`, the document is terminally locked against further updates.
7. List queries (`allow list`) enforce `resource.data.ownerId == request.auth.uid` on the server side.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Unauthenticated Create**: Create `/lostItems/item1` with `request.auth == null` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: Create `/lostItems/item1` with `email_verified: false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing**: Create `/lostItems/item1` with `ownerId: "other-user-uid"` != `request.auth.uid` -> `PERMISSION_DENIED`.
4. **Initial Status Bypass**: Create `/lostItems/item1` with `status: "반환완료"` directly -> `PERMISSION_DENIED`.
5. **Shadow / Ghost Field Injection (Create)**: Create with extra key `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Client-Forged Timestamp (Create)**: Create with client timestamp instead of `request.time` -> `PERMISSION_DENIED`.
7. **Oversized String Poisoning**: Create with `name` > 100 chars or `itemId` > 128 chars / invalid characters -> `PERMISSION_DENIED`.
8. **Cross-User Read/List**: `get` or `list` `/lostItems` without `ownerId == request.auth.uid` -> `PERMISSION_DENIED`.
9. **Unauthorized Field Mutation (Update)**: Update `name` or `ownerId` during return action -> `PERMISSION_DENIED`.
10. **Shadow Field Injection (Update)**: Update with `affectedKeys` including `extraField` -> `PERMISSION_DENIED`.
11. **Terminal State Reversal**: Update an item whose `status` is already `"반환완료"` -> `PERMISSION_DENIED`.
12. **Cross-User Delete**: Delete `/lostItems/{itemId}` owned by another UID -> `PERMISSION_DENIED`.
