export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "MTM-WHV API is running",
        timestamp: new Date().toISOString()
      });
    }

    return new Response("MTM-WHV Beneficiary Portal API", {
      headers: {
        "Content-Type": "text/plain"
      }
    });
  }
};
