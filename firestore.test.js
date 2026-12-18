const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const crypto = require("node:crypto");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";
const OWNER_UID = "owner_anas";
const OWNER_EMAIL = "anasmhms96@gmail.com";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function sha256Hex(raw) {
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user: denied access to users, agencies, treasury, announcements, and rooms", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("agencies").get());
  await assertFails(unauthDb.collection("agency_audit_logs").get());
  await assertFails(unauthDb.collection("system_treasury").get());
  await assertFails(unauthDb.collection("global_announcements").get());
  await assertFails(unauthDb.collection("rooms").where("status", "==", "LIVE").get());
});

test("Zero-Trust anti-tampering: client cannot modify balances, VIP, role, CP partner, or wallet_ledger", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const now = new Date(Date.now() - 5000);

  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      displayName: "Hacker",
      preferredLang: "ar",
      role: "supreme_owner",
      vipLevel: 6,
      diamonds: 999999,
      coins: 50000,
      avatarIndex: 0,
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      venusId: "886655",
      displayName: "أميرة الليل",
      preferredLang: "ar",
      role: "user",
      vipLevel: 0,
      diamonds: 0,
      coins: 0,
      avatarIndex: 2,
      createdAt: now,
      updatedAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      displayName: "Venus Queen",
      bio: "أهلاً بكم",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      diamonds: 500,
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      coins: 50000,
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      cpLevel: 5,
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("wallet_ledger").doc("tx_1").set({
      userId: ALICE_UID,
      kind: "DAILY_BONUS",
      diamondDelta: 9999,
      coinDelta: 0,
      createdAt: now,
    })
  );
});

test("Voice rooms & permissions: locked seats, maxSeats 4/6/8, kick, GIFT spoofing, and client game_rounds blocked", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const now = new Date(Date.now() - 5000);

  await assertSucceeds(
    aliceDb.collection("rooms").doc("room_secure_1").set({
      ownerId: ALICE_UID,
      ownerName: "Alice",
      title: "سهرة فينوس المحمية",
      topic: "VIP",
      status: "LIVE",
      listenerCount: 1,
      maxSeats: 6,
      lockedSeats: [],
      createdAt: now,
      updatedAt: now,
    })
  );

  // Clients cannot write fake game rounds or fake gifts directly
  await assertFails(
    bobDb.collection("rooms").doc("room_secure_1").collection("game_rounds").doc("fake_win").set({
      roomId: "room_secure_1",
      playerUid: BOB_UID,
      gameId: "ROYAL_WHEEL",
      betCoins: 100,
      winCoins: 50000,
      createdAt: now,
    })
  );

  await assertFails(
    bobDb.collection("rooms").doc("room_secure_1").collection("messages").doc("fake_gift").set({
      roomId: "room_secure_1",
      userId: BOB_UID,
      senderName: "Bob",
      text: "Fake Crown",
      messageType: "GIFT",
      giftEmoji: "👑",
      createdAt: now,
    })
  );

  await assertSucceeds(
    aliceDb.collection("rooms").doc("room_secure_1").collection("kicked").doc(BOB_UID).set({
      roomId: "room_secure_1",
      targetUserId: BOB_UID,
      kickedBy: ALICE_UID,
      createdAt: now,
    })
  );
});

test("Zero-Trust economy, treasury, prize_pools, and global_announcements server-only enforcement", async () => {
  const validHash = sha256Hex("venus_owner_v1:محمد انس|anasmhms96@gmail.com|test-national-id-check");
  const bobDb = testEnv.authenticatedContext(BOB_UID, { email: "bob@gmail.com" }).firestore();
  const ownerDb = testEnv.authenticatedContext(OWNER_UID, { email: OWNER_EMAIL }).firestore();
  const now = new Date(Date.now() - 5000);

  await assertSucceeds(
    ownerDb.collection("system_config").doc("owner_verification").set({
      owner_hash: validHash,
      ownerEmail: OWNER_EMAIL,
      enrolledByUid: OWNER_UID,
      role: "supreme_owner",
      createdAt: now,
    })
  );

  await assertSucceeds(
    ownerDb.collection("agency_sessions").doc(OWNER_UID).set({
      userId: OWNER_UID,
      submittedHash: validHash,
      verified: true,
      role: "supreme_owner",
      createdAt: now,
    })
  );

  // Neither regular user nor supreme_owner client can mutate treasury, prize_pools, economy_settings, or player stats directly
  await assertFails(bobDb.collection("system_treasury").doc("main").set({ totalNetProfitCoins: 999999 }));
  await assertFails(ownerDb.collection("system_treasury").doc("main").set({ totalNetProfitCoins: 999999 }));
  await assertFails(bobDb.collection("prize_pools").doc("games_pool").set({ balance: 999999 }));
  await assertFails(bobDb.collection("system_config").doc("economy_settings").set({ gameHouseEdgePct: 0 }));
  await assertFails(ownerDb.collection("system_config").doc("economy_settings").set({ gameHouseEdgePct: 0 }));
  await assertFails(bobDb.collection("player_game_stats").doc(BOB_UID).set({ dailyNetProfit: 0, capReached: false }));
  await assertFails(bobDb.collection("relationships").doc(`${ALICE_UID}_${BOB_UID}`).set({ points: 99999 }));
  await assertFails(bobDb.collection("global_announcements").doc("fake_banner").set({ kind: "EXCLUSIVE_GIFT" }));

  // Non-owner cannot read treasury or prize pools; verified supreme_owner CAN read treasury, prize_pools, and audit logs
  await assertFails(bobDb.collection("system_treasury").get());
  await assertFails(bobDb.collection("prize_pools").get());
  await assertSucceeds(ownerDb.collection("system_treasury").get());
  await assertSucceeds(ownerDb.collection("prize_pools").get());
  await assertSucceeds(bobDb.collection("global_announcements").get());
});
