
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

    // Serve website files
    return env.ASSETS.fetch(request);
  }
};
