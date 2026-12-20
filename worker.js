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
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // API health check
    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "MTM-WHV API is running"
      });
    }

    // D1 database connection test
    if (url.pathname === "/api/db-test") {
      try {
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).all();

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

    // D1 database schema
    if (url.pathname === "/api/db-schema") {
      try {
        const tables = [
          "StaffUsers",
          "BeneficiaryApplications",
          "ApplicationDocuments",
          "ApplicationStatusHistory"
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

    // Beneficiary registration API
    if (url.pathname === "/api/register" && request.method === "POST") {
      try {
        const data = await request.json();

        const fullName = String(data.fullName || "").trim();
        const mobile = String(data.mobile || "").trim();
        const aadhaarMasked = String(data.aadhaarMasked || "").trim();
        const district = String(data.district || "").trim();
        const scheme = String(data.scheme || "").trim();

        if (!fullName) {
          return Response.json({
            success: false,
            message: "Beneficiary name is required"
          }, { status: 400 });
        }

        const applicationNumber =
          "MTMWHV-" +
          new Date().toISOString().slice(0, 10).replaceAll("-", "") +
          "-" +
          crypto.randomUUID().slice(0, 6).toUpperCase();

        const result = await env.DB.prepare(`
          INSERT INTO BeneficiaryApplications
          (ApplicationNumber, FullName, AadhaarMasked, Mobile, District, Scheme, Status)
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
          (ApplicationID, OldStatus, NewStatus, ChangedBy, Remarks)
          VALUES (?, NULL, 'SUBMITTED', 'PUBLIC', 'Application submitted')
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


    // Application tracking API
if (url.pathname === "/api/track" && request.method === "GET") {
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
    // Serve website files
    return env.ASSETS.fetch(request);
  }


  
};
