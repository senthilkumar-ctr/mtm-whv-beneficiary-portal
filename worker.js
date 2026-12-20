
/* =========================================================
   MTM-WHV BENEFICIARY PORTAL
   Cloudflare Worker + D1 + Google Drive OAuth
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
// 2. FAMILY MEMBER HELPER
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
// 3. BASE64 HELPER
// ---------------------------------------------------------

function base64ToBytes(value) {
  const binary = atob(value);

  return Uint8Array.from(
    binary,
    character => character.charCodeAt(0)
  );
}

// ---------------------------------------------------------
// 4. ENCRYPT GOOGLE REFRESH TOKEN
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

  let binary = "";

  combined.forEach(byte => {
    binary += String.fromCharCode(byte);
  });

  return btoa(binary);
}

// ---------------------------------------------------------
// 5. DECRYPT GOOGLE REFRESH TOKEN
// ---------------------------------------------------------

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
// 6. GET GOOGLE ACCESS TOKEN
// ---------------------------------------------------------

async function getGoogleAccessToken(env) {
  if (
    !env.GOOGLE_CLIENT_ID ||
    !env.GOOGLE_CLIENT_SECRET ||
    !env.GOOGLE_TOKEN_ENCRYPTION_KEY
  ) {
    throw new Error("Google configuration is incomplete.");
  }

  const savedToken = await env.DB.prepare(`
    SELECT RefreshTokenEncrypted
    FROM GoogleOAuthTokens
    ORDER BY TokenID DESC
    LIMIT 1
  `).first();

  if (!savedToken) {
    throw new Error("Google Drive is not authorized.");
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
// 7. WORKER ROUTES
// ---------------------------------------------------------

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
          "<h2>Google Drive authorization successful</h2>" +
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

        if (folder.mimeType !== "application/vnd.google-apps.folder") {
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



     if (
  url.pathname === "/api/staff/send-otp" &&
  request.method === "POST"
) {
  try {
    const data = await request.json();
    const email = String(data.email || "").trim().toLowerCase();

    if (!email) {
      return Response.json({
        success: false,
        message: "Staff email is required."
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

    const otp = String(
      crypto.getRandomValues(new Uint32Array(1))[0] % 1000000
    ).padStart(6, "0");

    const gmailToken = await getGoogleAccessToken(env);

    const message = [
      `To: ${staff.Email}`,
      "Subject: MTM-WHV Staff Login OTP",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=UTF-8",
      "",
      `Dear ${staff.FullName},`,
      "",
      `Your MTM-WHV Staff Login OTP is: ${otp}`,
      "",
      "This OTP is valid for 5 minutes.",
      "Do not share this OTP with anyone."
    ].join("\r\n");

    const encodedMessage = btoa(
      String.fromCharCode(
        ...new TextEncoder().encode(message)
      )
    ).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

    const gmailResponse = await fetch(
      "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gmailToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          raw: encodedMessage
        })
      }
    );

    if (!gmailResponse.ok) {
      throw new Error("Gmail could not send the OTP.");
    }

    return Response.json({
      success: true,
      message: "OTP email sent successfully."
    });

  } catch (error) {
    return Response.json({
      success: false,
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


async function uploadToGoogleDrive(env, file) {
    const accessToken = await getGoogleAccessToken(env);

    const metadata = {
        name: file.name,
        parents: [env.GOOGLE_DRIVE_FOLDER_ID]
    };

    const boundary = "mtmwhvboundary";

    const fileBytes = Uint8Array.from(
        atob(file.base64),
        c => c.charCodeAt(0)
    );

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
        headerBytes.length + fileBytes.length + footerBytes.length
    );

    body.set(headerBytes, 0);
    body.set(fileBytes, headerBytes.length);
    body.set(footerBytes, headerBytes.length + fileBytes.length);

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
        throw new Error(result.error?.message || "Google Drive upload failed");
    }

    return result;
}
