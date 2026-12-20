
/* =========================================================
   MTM-WHV BENEFICIARY PORTAL
   Cloudflare Worker + D1 + Google Drive + Gmail OTP
   ========================================================= */

// ---------------------------------------------------------
// 1. MASKING HELPERS
// ---------------------------------------------------------

function maskAadhaar(value) {
  const digits = String(value || "").replace(/\D/g, "");

  if (digits.length !== 12) {
    throw new Error("Invalid Aadhaar number");
  }

  return "XXXX XXXX " + digits.slice(-4);
}

function maskRationCard(value) {
  const card = String(value || "").trim().toUpperCase();

  if (card.length < 4) {
    throw new Error("Invalid ration card number");
  }

  return "XXXX XXXX " + card.slice(-4);
}

// ---------------------------------------------------------
// 2. BASE64 HELPERS
// ---------------------------------------------------------

function base64ToBytes(value) {
  const binary = atob(value);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );
}

function bytesToBase64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function randomBase64Url(length = 32) {
  const bytes = crypto.getRandomValues(
    new Uint8Array(length)
  );

  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

// ---------------------------------------------------------
// 3. HASH HELPER
// ---------------------------------------------------------

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

// ---------------------------------------------------------
// 4. FAMILY MEMBER HELPER
// ---------------------------------------------------------

async function saveFamilyMembers(env, applicationID, familyMembers) {
  if (!Array.isArray(familyMembers)) {
    throw new Error("Invalid family members data");
  }

  for (const member of familyMembers) {
    await env.DB.prepare(`
      INSERT INTO FamilyMembers
      (
        ApplicationID,
        FamilyMemberName,
        Relationship,
        Gender,
        DateOfBirth,
        WorkerCategory
      )
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      applicationID,
      String(member.FamilyMemberName || "").trim(),
      String(member.Relationship || "").trim(),
      String(member.Gender || "").trim(),
      String(member.DateOfBirth || "").trim(),
      String(member.WorkerCategory || "").trim()
    ).run();
  }
}

// ---------------------------------------------------------
// 5. GOOGLE TOKEN ENCRYPTION
// ---------------------------------------------------------

async function encryptToken(token, secret) {
  const keyBytes = base64ToBytes(secret);

  if (keyBytes.length !== 32) {
    throw new Error("Encryption key must be 32 bytes.");
  }

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    "AES-GCM",
    false,
    ["encrypt"]
  );

  const iv = crypto.getRandomValues(
    new Uint8Array(12)
  );

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv
    },
    key,
    new TextEncoder().encode(token)
  );

  const combined = new Uint8Array(
    iv.length + encrypted.byteLength
  );

  combined.set(iv);
  combined.set(new Uint8Array(encrypted), iv.length);

  return bytesToBase64(combined);
}

async function decryptToken(encryptedToken, secret) {
  const keyBytes = base64ToBytes(secret);

  if (keyBytes.length !== 32) {
    throw new Error("Encryption key must be 32 bytes.");
  }

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    "AES-GCM",
    false,
    ["decrypt"]
  );

  const combined = base64ToBytes(encryptedToken);

  if (combined.length <= 12) {
    throw new Error("Invalid encrypted token.");
  }

  const iv = combined.slice(0, 12);
  const encrypted = combined.slice(12);

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv
    },
    key,
    encrypted
  );

  return new TextDecoder().decode(decrypted);
}

// ---------------------------------------------------------
// 6. GOOGLE ACCESS TOKEN
// ---------------------------------------------------------

async function getGoogleAccessToken(env) {
  const missingSettings = [];

  if (!env.GOOGLE_CLIENT_ID) {
    missingSettings.push("GOOGLE_CLIENT_ID");
  }

  if (!env.GOOGLE_CLIENT_SECRET) {
    missingSettings.push("GOOGLE_CLIENT_SECRET");
  }

  if (!env.GOOGLE_TOKEN_ENCRYPTION_KEY) {
    missingSettings.push("GOOGLE_TOKEN_ENCRYPTION_KEY");
  }

  if (missingSettings.length > 0) {
    throw new Error(
      "Missing Worker settings: " +
      missingSettings.join(", ")
    );
  }

  const savedToken = await env.DB.prepare(`
    SELECT RefreshTokenEncrypted
    FROM GoogleOAuthTokens
    ORDER BY TokenID DESC
    LIMIT 1
  `).first();

  if (!savedToken) {
    throw new Error("Google authorization is not available.");
  }

  const refreshToken = await decryptToken(
    savedToken.RefreshTokenEncrypted,
    env.GOOGLE_TOKEN_ENCRYPTION_KEY
  );

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error_description ||
      result.error ||
      "Google access token request failed."
    );
  }

  return result.access_token;
}

// ---------------------------------------------------------
// 7. ENSURE STAFF AUTHENTICATION TABLES
// ---------------------------------------------------------

async function ensureStaffAuthTables(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS StaffLoginOtps (
      StaffID INTEGER PRIMARY KEY,
      OtpHash TEXT NOT NULL,
      ExpiresAt TEXT NOT NULL,
      Attempts INTEGER NOT NULL DEFAULT 0,
      LastSentAt TEXT NOT NULL
    )
  `).run();

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS StaffSessions (
      SessionID INTEGER PRIMARY KEY AUTOINCREMENT,
      StaffID INTEGER NOT NULL,
      SessionTokenHash TEXT NOT NULL UNIQUE,
      ExpiresAt TEXT NOT NULL,
      CreatedAt TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `).run();
}

// ---------------------------------------------------------
// 8. SEND GMAIL MESSAGE
// ---------------------------------------------------------

async function sendGmailMessage(env, recipient, subject, body) {
  const accessToken = await getGoogleAccessToken(env);

  const message = [
    `To: ${recipient}`,
    `Subject: ${subject}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "",
    body
  ].join("\r\n");

  const messageBytes = new TextEncoder().encode(message);

  const encodedMessage = bytesToBase64(messageBytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

  const response = await fetch(
    "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        raw: encodedMessage
      })
    }
  );

  if (!response.ok) {
    const error = await response.json();

    throw new Error(
      error.error?.message ||
      "Gmail could not send the message."
    );
  }

  return true;
}

// ---------------------------------------------------------
// 9. WORKER ROUTES
// ---------------------------------------------------------

// ---------------------------------------------------------
// 9. STAFF SESSION HELPERS
// ---------------------------------------------------------

const SESSION_HOURS = 6;

function getBearerToken(request) {
  const authorization = request.headers.get("Authorization") || "";

  return authorization.startsWith("Bearer ")
    ? authorization.slice(7).trim()
    : "";
}

// Returns the active StaffUsers row for a valid session, or null.
// With { extend: true } the session slides forward by SESSION_HOURS.
async function getStaffFromSession(request, env, options = {}) {
  const sessionToken = getBearerToken(request);

  if (!sessionToken) {
    return null;
  }

  await ensureStaffAuthTables(env);

  const tokenHash = await sha256(sessionToken);

  const row = await env.DB.prepare(`
    SELECT
      u.*,
      s.SessionID AS SessionID,
      s.ExpiresAt AS SessionExpiresAt
    FROM StaffSessions s
    JOIN StaffUsers u ON u.StaffID = s.StaffID
    WHERE s.SessionTokenHash = ?
      AND u.IsActive = 1
    LIMIT 1
  `).bind(tokenHash).first();

  if (!row) {
    return null;
  }

  if (new Date(row.SessionExpiresAt).getTime() < Date.now()) {
    await env.DB.prepare(`
      DELETE FROM StaffSessions
      WHERE SessionID = ?
    `).bind(row.SessionID).run();

    return null;
  }

  if (options.extend) {
    await env.DB.prepare(`
      UPDATE StaffSessions
      SET ExpiresAt = ?
      WHERE SessionID = ?
    `).bind(
      new Date(Date.now() + SESSION_HOURS * 60 * 60 * 1000).toISOString(),
      row.SessionID
    ).run();
  }

  return row;
}

function sessionExpiredResponse() {
  return Response.json({
    success: false,
    ok: false,
    message: "Session expired. Please sign in again."
  }, { status: 401 });
}

function splitList(value) {
  if (Array.isArray(value)) {
    return value.map(item => String(item).trim()).filter(Boolean);
  }

  const text = String(value || "").trim();

  if (!text) {
    return [];
  }

  if (text.startsWith("[")) {
    try {
      return splitList(JSON.parse(text));
    } catch (error) {
      // fall through to delimiter split
    }
  }

  return text.split(/[;,|]/).map(item => item.trim()).filter(Boolean);
}

function pickField(row, names) {
  for (const name of names) {
    if (row[name] !== undefined && row[name] !== null && String(row[name]).trim() !== "") {
      return String(row[name]).trim();
    }
  }

  return "";
}

// Reads a lookup table. A missing table returns [] instead of failing login.
async function readTableSafely(env, tableName) {
  try {
    const result = await env.DB.prepare(
      `SELECT * FROM ${tableName}`
    ).all();

    return result.results || [];
  } catch (error) {
    return [];
  }
}

export default {

  async fetch(request, env) {

    const url = new URL(request.url);

    // -----------------------------------------------------
    // GOOGLE OAUTH START
    // -----------------------------------------------------

    if (url.pathname === "/api/google/oauth/start") {

      try {
        if (
          !env.GOOGLE_CLIENT_ID ||
          !env.GOOGLE_REDIRECT_URI
        ) {
          throw new Error(
            "Google OAuth settings are missing in Worker."
          );
        }

        const state = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO GoogleOAuthStates (State)
          VALUES (?)
        `).bind(state).run();

        const googleURL = new URL(
          "https://accounts.google.com/o/oauth2/v2/auth"
        );

        googleURL.searchParams.set(
          "client_id",
          env.GOOGLE_CLIENT_ID
        );

        googleURL.searchParams.set(
          "redirect_uri",
          env.GOOGLE_REDIRECT_URI
        );

        googleURL.searchParams.set(
          "response_type",
          "code"
        );

        googleURL.searchParams.set(
          "scope",
          "https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/gmail.send"
        );

        googleURL.searchParams.set(
          "access_type",
          "offline"
        );

        googleURL.searchParams.set(
          "prompt",
          "consent"
        );

        googleURL.searchParams.set(
          "state",
          state
        );

        return Response.redirect(
          googleURL.toString(),
          302
        );

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // GOOGLE OAUTH CALLBACK
    // -----------------------------------------------------

    if (url.pathname === "/api/google/oauth/callback") {

      try {
        if (
          !env.GOOGLE_CLIENT_ID ||
          !env.GOOGLE_CLIENT_SECRET ||
          !env.GOOGLE_REDIRECT_URI ||
          !env.GOOGLE_TOKEN_ENCRYPTION_KEY
        ) {
          throw new Error(
            "Google OAuth configuration is incomplete."
          );
        }

        const code = url.searchParams.get("code");
        const state = url.searchParams.get("state");

        if (!code || !state) {
          throw new Error(
            "Authorization code or state is missing."
          );
        }

        const savedState = await env.DB.prepare(`
          SELECT State
          FROM GoogleOAuthStates
          WHERE State = ?
        `).bind(state).first();

        if (!savedState) {
          throw new Error(
            "Invalid or expired authorization state."
          );
        }

        await env.DB.prepare(`
          DELETE FROM GoogleOAuthStates
          WHERE State = ?
        `).bind(state).run();

        const tokenResponse = await fetch(
          "https://oauth2.googleapis.com/token",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              code,
              client_id: env.GOOGLE_CLIENT_ID,
              client_secret: env.GOOGLE_CLIENT_SECRET,
              redirect_uri: env.GOOGLE_REDIRECT_URI,
              grant_type: "authorization_code"
            })
          }
        );

        const tokens = await tokenResponse.json();

        if (!tokenResponse.ok) {
          throw new Error(
            tokens.error_description ||
            tokens.error ||
            "Google token exchange failed."
          );
        }

        if (!tokens.refresh_token) {
          throw new Error(
            "Google did not return a refresh token. Please authorize again."
          );
        }

        const encryptedToken = await encryptToken(
          tokens.refresh_token,
          env.GOOGLE_TOKEN_ENCRYPTION_KEY
        );

        await env.DB.prepare(`
          DELETE FROM GoogleOAuthTokens
        `).run();

        await env.DB.prepare(`
          INSERT INTO GoogleOAuthTokens
          (RefreshTokenEncrypted)
          VALUES (?)
        `).bind(encryptedToken).run();

        return new Response(
          "<h2>Google authorization successful</h2>" +
          "<p>Your authorization token has been stored securely.</p>" +
          "<p>You may close this page.</p>",
          {
            headers: {
              "Content-Type": "text/html; charset=UTF-8",
              "Cache-Control": "no-store"
            }
          }
        );

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, {
          status: 400,
          headers: {
            "Cache-Control": "no-store"
          }
        });
      }
    }

    // -----------------------------------------------------
    // GOOGLE DRIVE CONNECTION TEST
    // -----------------------------------------------------

    if (url.pathname === "/api/google/drive-test") {

      try {
        const accessToken = await getGoogleAccessToken(env);

        if (!env.GOOGLE_DRIVE_FOLDER_ID) {
          throw new Error(
            "Google Drive folder ID is missing."
          );
        }

        const folderResponse = await fetch(
          "https://www.googleapis.com/drive/v3/files/" +
          encodeURIComponent(env.GOOGLE_DRIVE_FOLDER_ID) +
          "?fields=id,name,mimeType",
          {
            headers: {
              Authorization: `Bearer ${accessToken}`
            }
          }
        );

        const folder = await folderResponse.json();

        if (!folderResponse.ok) {
          throw new Error(
            folder.error?.message ||
            "Google Drive folder access failed."
          );
        }

        if (
          folder.mimeType !==
          "application/vnd.google-apps.folder"
        ) {
          throw new Error(
            "Configured Google Drive ID is not a folder."
          );
        }

        return Response.json({
          success: true,
          message: "Google Drive connected successfully.",
          folderName: folder.name,
          folderAccessible: true
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // STAFF SEND OTP
    // -----------------------------------------------------

    if (
      url.pathname === "/api/staff/send-otp" &&
      request.method === "POST"
    ) {

      try {
        await ensureStaffAuthTables(env);

        const data = await request.json();

        const email = String(
          data.email || ""
        ).trim().toLowerCase();

        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return Response.json({
            success: false,
            message: "Enter a valid staff email address."
          }, { status: 400 });
        }

        const staff = await env.DB.prepare(`
          SELECT StaffID, FullName, Email, Role
          FROM StaffUsers
          WHERE LOWER(Email) = ?
            AND IsActive = 1
          LIMIT 1
        `).bind(email).first();

        if (!staff) {
          return Response.json({
            success: false,
            message: "Active staff account not found."
          }, { status: 404 });
        }

        const previousOtp = await env.DB.prepare(`
          SELECT LastSentAt
          FROM StaffLoginOtps
          WHERE StaffID = ?
        `).bind(staff.StaffID).first();

        if (previousOtp) {
          const lastSent = new Date(
            previousOtp.LastSentAt
          ).getTime();

          if (
            Number.isFinite(lastSent) &&
            Date.now() - lastSent < 60000
          ) {
            return Response.json({
              success: false,
              message: "Please wait one minute before requesting another OTP."
            }, { status: 429 });
          }
        }

        const randomValue = crypto.getRandomValues(
          new Uint32Array(1)
        )[0];

        const otp = String(
          randomValue % 1000000
        ).padStart(6, "0");

        const otpHash = await sha256(
          staff.StaffID + ":" + otp
        );

        const expiresAt = new Date(
          Date.now() + 5 * 60 * 1000
        ).toISOString();

        const now = new Date().toISOString();

        await env.DB.prepare(`
          INSERT INTO StaffLoginOtps
          (
            StaffID,
            OtpHash,
            ExpiresAt,
            Attempts,
            LastSentAt
          )
          VALUES (?, ?, ?, 0, ?)
          ON CONFLICT(StaffID)
          DO UPDATE SET
            OtpHash = excluded.OtpHash,
            ExpiresAt = excluded.ExpiresAt,
            Attempts = 0,
            LastSentAt = excluded.LastSentAt
        `).bind(
          staff.StaffID,
          otpHash,
          expiresAt,
          now
        ).run();

        await sendGmailMessage(
          env,
          staff.Email,
          "MTM-WHV Staff Login OTP",
          [
            `Dear ${staff.FullName},`,
            "",
            `Your MTM-WHV Staff Login OTP is: ${otp}`,
            "",
            "This OTP is valid for 5 minutes.",
            "Do not share this OTP with anyone.",
            "",
            "MTM-WHV Beneficiary Portal"
          ].join("\n")
        );

        return Response.json({
          success: true,
          message: "OTP email sent successfully. Please check your inbox and spam folder."
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // STAFF VERIFY OTP
    // -----------------------------------------------------

    if (
      url.pathname === "/api/staff/verify-otp" &&
      request.method === "POST"
    ) {

      try {
        await ensureStaffAuthTables(env);

        const data = await request.json();

        const email = String(
          data.email || ""
        ).trim().toLowerCase();

        const otp = String(
          data.otp || ""
        ).trim();

        if (!email || !/^\d{6}$/.test(otp)) {
          return Response.json({
            success: false,
            message: "Enter your registered email and six-digit OTP."
          }, { status: 400 });
        }

        const staff = await env.DB.prepare(`
          SELECT StaffID, FullName, Email, Role
          FROM StaffUsers
          WHERE LOWER(Email) = ?
            AND IsActive = 1
          LIMIT 1
        `).bind(email).first();

        if (!staff) {
          return Response.json({
            success: false,
            message: "Invalid login details."
          }, { status: 401 });
        }

        const savedOtp = await env.DB.prepare(`
          SELECT OtpHash, ExpiresAt, Attempts
          FROM StaffLoginOtps
          WHERE StaffID = ?
        `).bind(staff.StaffID).first();

        if (!savedOtp) {
          return Response.json({
            success: false,
            message: "OTP not found. Please request a new OTP."
          }, { status: 400 });
        }

        if (new Date(savedOtp.ExpiresAt).getTime() < Date.now()) {
          await env.DB.prepare(`
            DELETE FROM StaffLoginOtps
            WHERE StaffID = ?
          `).bind(staff.StaffID).run();

          return Response.json({
            success: false,
            message: "OTP expired. Please request a new OTP."
          }, { status: 400 });
        }

        if (savedOtp.Attempts >= 5) {
          await env.DB.prepare(`
            DELETE FROM StaffLoginOtps
            WHERE StaffID = ?
          `).bind(staff.StaffID).run();

          return Response.json({
            success: false,
            message: "Too many incorrect attempts. Request a new OTP."
          }, { status: 429 });
        }

        const suppliedHash = await sha256(
          staff.StaffID + ":" + otp
        );

        if (suppliedHash !== savedOtp.OtpHash) {
          await env.DB.prepare(`
            UPDATE StaffLoginOtps
            SET Attempts = Attempts + 1
            WHERE StaffID = ?
          `).bind(staff.StaffID).run();

          return Response.json({
            success: false,
            message: "Incorrect OTP."
          }, { status: 401 });
        }

        await env.DB.prepare(`
          DELETE FROM StaffLoginOtps
          WHERE StaffID = ?
        `).bind(staff.StaffID).run();

        const sessionToken = randomBase64Url(32);

        const sessionTokenHash = await sha256(
          sessionToken
        );

        const sessionExpiry = new Date(
          Date.now() + 6 * 60 * 60 * 1000
        ).toISOString();

        await env.DB.prepare(`
          INSERT INTO StaffSessions
          (
            StaffID,
            SessionTokenHash,
            ExpiresAt
          )
          VALUES (?, ?, ?)
        `).bind(
          staff.StaffID,
          sessionTokenHash,
          sessionExpiry
        ).run();

        return Response.json({
          success: true,
          message: "Staff login successful.",
          sessionToken,
          expiresAt: sessionExpiry,
          user: {
            staffID: staff.StaffID,
            fullName: staff.FullName,
            email: staff.Email,
            role: staff.Role
          }
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

     
    // -----------------------------------------------------
    // ADMIN: LIST STAFF ACCOUNTS
    // -----------------------------------------------------

    if (
      url.pathname === "/api/admin/users" &&
      request.method === "GET"
    ) {

      try {
        // Validate the real Cloudflare login session.
        const staff = await getStaffFromSession(
          request,
          env,
          { extend: true }
        );

        if (!staff) {
          return sessionExpiredResponse();
        }

        // Only administrator can view staff accounts.
        if (
          String(staff.Role || "").toUpperCase() !== "ADMIN"
        ) {
          return Response.json({
            success: false,
            message: "Administrator access required."
          }, { status: 403 });
        }

        // Read actual staff accounts from D1.
        const result = await env.DB.prepare(`
          SELECT
            StaffID,
            FullName,
            Email,
            Role,
            IsActive,
            CreatedAt
          FROM StaffUsers
          ORDER BY StaffID
        `).all();

        const users = (result.results || []).map(user => ({
          StaffID: user.StaffID,
          DisplayName: user.FullName,
          Email: user.Email,
          Role: user.Role,
          Districts: "",
          Status: Number(user.IsActive) === 1
            ? "ACTIVE"
            : "INACTIVE",
          CreatedAt: user.CreatedAt
        }));

        return Response.json({
          success: true,
          users
        }, {
          headers: {
            "Cache-Control": "no-store"
          }
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

     // -----------------------------------------------------
// ADMIN: LIST ACTIVE ROLES
// -----------------------------------------------------

if (
  url.pathname === "/api/admin/roles" &&
  request.method === "GET"
) {
  try {
    const staff = await getStaffFromSession(
      request,
      env,
      { extend: true }
    );

    if (!staff) {
      return sessionExpiredResponse();
    }

    if (
      String(staff.Role || "").toUpperCase() !== "ADMIN"
    ) {
      return Response.json({
        success: false,
        message: "Administrator access required."
      }, { status: 403 });
    }

    const result = await env.DB.prepare(`
      SELECT
        RoleId,
        RoleName,
        Description,
        BaseRole,
        PermissionsJson,
        Status,
        IsSystem
      FROM Role_Master
      WHERE Status = 'ACTIVE'
      ORDER BY RoleId
    `).all();

    const roles = (result.results || []).map(role => {
      let permissions = {};

      try {
        permissions = JSON.parse(role.PermissionsJson || "{}");
      } catch (error) {
        permissions = {};
      }

      return {
        RoleId: role.RoleId,
        RoleName: role.RoleName,
        Description: role.Description,
        BaseRole: role.BaseRole,
        Permissions: permissions,
        Status: role.Status,
        IsSystem: Number(role.IsSystem) === 1
      };
    });

    return Response.json({
      success: true,
      roles
    }, {
      headers: {
        "Cache-Control": "no-store"
      }
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: error.message
    }, { status: 500 });
  }
}
     
    // -----------------------------------------------------
    // STAFF LOGOUT
    // -----------------------------------------------------

    if (
      url.pathname === "/api/staff/logout" &&
      request.method === "POST"
    ) {

      try {
        const authorization = request.headers.get(
          "Authorization"
        ) || "";

        const sessionToken = authorization.startsWith("Bearer ")
          ? authorization.slice(7).trim()
          : "";

        if (!sessionToken) {
          return Response.json({
            success: false,
            message: "Session token is required."
          }, { status: 401 });
        }

        const tokenHash = await sha256(sessionToken);

        await env.DB.prepare(`
          DELETE FROM StaffSessions
          WHERE SessionTokenHash = ?
        `).bind(tokenHash).run();

        return Response.json({
          success: true,
          message: "Logged out successfully."
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // STAFF APP DATA (replaces getAppData)
    // -----------------------------------------------------

    if (
      url.pathname === "/api/staff/app-data" &&
      (request.method === "POST" || request.method === "GET")
    ) {

      try {
        const staff = await getStaffFromSession(
          request,
          env,
          { extend: true }
        );

        if (!staff) {
          return sessionExpiredResponse();
        }

        const role = String(staff.Role || "").toUpperCase();

        let userDistricts = splitList(
          staff.Districts ?? staff.AllowedDistricts ?? staff.DistrictName
        );

        if (!userDistricts.length && role === "ADMIN") {
          userDistricts = ["ALL"];
        }

        const hasAllDistricts = userDistricts.some(
          district => district.toUpperCase() === "ALL"
        );

        const districtRows = await readTableSafely(env, "Districts");

        const allDistricts = districtRows
          .map(row => pickField(row, ["DistrictName", "District Name", "Name"]))
          .filter(Boolean)
          .sort((a, b) => a.localeCompare(b));

        const allowedDistricts = hasAllDistricts
          ? allDistricts
          : userDistricts;

        const allowedLookup = new Set(
          allowedDistricts.map(district => district.toUpperCase())
        );

        const locationRows = await readTableSafely(env, "LocationMaster");

        const locationMaster = locationRows
          .map((row, index) => ({
            "S.No": String(index + 1),
            "District Name": pickField(row, ["DistrictName", "District Name"]),
            "geography": pickField(row, ["Geography", "geography"]),
            "HUD Name": pickField(row, ["HUDName", "HUD Name"]),
            "Block Name": pickField(row, ["BlockName", "Block Name"]),
            "PHC Name": pickField(row, ["PHCName", "PHC Name"]),
            "HSC Name": pickField(row, ["HSCName", "HSC Name"]),
            "NIN No": pickField(row, ["NINNumber", "NINNo", "NIN No"]),
            "HMIS Code": pickField(row, ["HMISCode", "HMIS Code"])
          }))
          .filter(row =>
            hasAllDistricts ||
            allowedLookup.has(row["District Name"].toUpperCase())
          );

        const payload = {
          success: true,
          ok: true,
          user: {
            name: staff.FullName,
            email: staff.Email,
            role: staff.Role,
            districts: userDistricts,
            mustChangePassword: false
          },
          locationMaster,
          stats: {}
        };

        // Omitted when empty so the page keeps its built-in district list.
        if (allowedDistricts.length) {
          payload.districts = allowedDistricts;
        }

        if (allDistricts.length) {
          payload.allDistricts = allDistricts;
        }

        return Response.json(payload);

      } catch (error) {
        return Response.json({
          success: false,
          ok: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // STAFF SESSION KEEP-ALIVE (replaces keepSessionAlive)
    // -----------------------------------------------------

    if (
      url.pathname === "/api/staff/keep-alive" &&
      request.method === "POST"
    ) {

      try {
        const staff = await getStaffFromSession(
          request,
          env,
          { extend: true }
        );

        if (!staff) {
          return sessionExpiredResponse();
        }

        return Response.json({
          success: true,
          ok: true
        });

      } catch (error) {
        return Response.json({
          success: false,
          ok: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // API HEALTH CHECK
    // -----------------------------------------------------

    if (url.pathname === "/api/health") {

      return Response.json({
        success: true,
        message: "MTM-WHV API is running",
        timestamp: new Date().toISOString()
      });
    }

    // -----------------------------------------------------
    // D1 DATABASE CONNECTION TEST
    // -----------------------------------------------------

    if (url.pathname === "/api/db-test") {

      try {
        const result = await env.DB.prepare(`
          SELECT name
          FROM sqlite_master
          WHERE type = 'table'
          ORDER BY name
        `).all();

        return Response.json({
          success: true,
          message: "D1 database connected successfully",
          tables: result.results
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // D1 DATABASE SCHEMA
    // -----------------------------------------------------

    if (url.pathname === "/api/db-schema") {

      try {
        const tables = [
          "StaffUsers",
          "StaffLoginOtps",
          "StaffSessions",
          "BeneficiaryApplications",
          "ApplicationDocuments",
          "ApplicationStatusHistory",
          "FamilyMembers",
          "GoogleOAuthStates",
          "GoogleOAuthTokens"
        ];

        const schema = {};

        for (const table of tables) {
          const result = await env.DB.prepare(
            `PRAGMA table_info("${table}")`
          ).all();

          schema[table] = result.results;
        }

        return Response.json({
          success: true,
          schema
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // BENEFICIARY REGISTRATION API
    // -----------------------------------------------------

    if (
      url.pathname === "/api/register" &&
      request.method === "POST"
    ) {

      try {
        const data = await request.json();

        const fullName = String(
          data.fullName || ""
        ).trim();

        const mobile = String(
          data.mobile || ""
        ).trim();

        const aadhaarMasked = String(
          data.aadhaarMasked || ""
        ).trim();

        const district = String(
          data.district || ""
        ).trim();

        const scheme = String(
          data.scheme || ""
        ).trim();

        if (!fullName) {
          return Response.json({
            success: false,
            message: "Beneficiary name is required"
          }, { status: 400 });
        }

        const applicationNumber =
          "MTMWHV-" +
          new Date().toISOString()
            .slice(0, 10)
            .replaceAll("-", "") +
          "-" +
          crypto.randomUUID()
            .slice(0, 6)
            .toUpperCase();

        const result = await env.DB.prepare(`
          INSERT INTO BeneficiaryApplications
          (
            ApplicationNumber,
            FullName,
            AadhaarMasked,
            Mobile,
            District,
            Scheme,
            Status
          )
          VALUES (?, ?, ?, ?, ?, ?, 'SUBMITTED')
        `).bind(
          applicationNumber,
          fullName,
          aadhaarMasked,
          mobile,
          district,
          scheme
        ).run();

        const applicationID = result.meta.last_row_id;

        await env.DB.prepare(`
          INSERT INTO ApplicationStatusHistory
          (
            ApplicationID,
            OldStatus,
            NewStatus,
            ChangedBy,
            Remarks
          )
          VALUES (
            ?, NULL, 'SUBMITTED',
            'PUBLIC',
            'Application submitted'
          )
        `).bind(applicationID).run();

        return Response.json({
          success: true,
          message: "Application submitted successfully",
          applicationID,
          applicationNumber,
          status: "SUBMITTED"
        }, { status: 201 });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // APPLICATION TRACKING API
    // -----------------------------------------------------

    if (
      url.pathname === "/api/track" &&
      request.method === "GET"
    ) {

      try {
        const applicationNumber =
          url.searchParams.get("applicationNumber");

        if (!applicationNumber) {
          return Response.json({
            success: false,
            message: "Application number is required"
          }, { status: 400 });
        }

        const result = await env.DB.prepare(`
          SELECT
            ApplicationNumber,
            FullName,
            District,
            Scheme,
            Status,
            CreatedAt
          FROM BeneficiaryApplications
          WHERE ApplicationNumber = ?
        `).bind(applicationNumber.trim()).first();

        if (!result) {
          return Response.json({
            success: false,
            message: "Application not found"
          }, { status: 404 });
        }

        return Response.json({
          success: true,
          application: result
        });

      } catch (error) {
        return Response.json({
          success: false,
          message: error.message
        }, { status: 500 });
      }
    }

    // -----------------------------------------------------
    // SERVE WEBSITE FILES
    // -----------------------------------------------------

    return env.ASSETS.fetch(request);

  }
};

// ---------------------------------------------------------
// 10. GOOGLE DRIVE FILE UPLOAD HELPER
// ---------------------------------------------------------

async function uploadToGoogleDrive(env, file) {

  const accessToken = await getGoogleAccessToken(env);

  if (!env.GOOGLE_DRIVE_FOLDER_ID) {
    throw new Error("Google Drive folder ID is missing.");
  }

  const metadata = {
    name: file.name,
    parents: [env.GOOGLE_DRIVE_FOLDER_ID]
  };

  const boundary = "mtmwhvboundary";

  const fileBytes = base64ToBytes(file.base64);

  const encoder = new TextEncoder();

  const header =
    `--${boundary}\r\n` +
    `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
    JSON.stringify(metadata) +
    `\r\n--${boundary}\r\n` +
    `Content-Type: ${file.type || "application/octet-stream"}\r\n\r\n`;

  const footer = `\r\n--${boundary}--`;

  const headerBytes = encoder.encode(header);
  const footerBytes = encoder.encode(footer);

  const body = new Uint8Array(
    headerBytes.length +
    fileBytes.length +
    footerBytes.length
  );

  body.set(headerBytes, 0);
  body.set(fileBytes, headerBytes.length);
  body.set(
    footerBytes,
    headerBytes.length + fileBytes.length
  );

  const response = await fetch(
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,mimeType",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": `multipart/related; boundary=${boundary}`
      },
      body
    }
  );

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      result.error?.message ||
      "Google Drive upload failed."
    );
  }

  return result;
}
