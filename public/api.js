const API_BASE_URL = "";

async function apiRequest(endpoint, options = {}) {
    const response = await fetch(`${API_BASE_URL}/api/${endpoint}`, {
        ...options,
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.message || "API request failed");
    }

    return result;
}

async function testAPIConnection() {
    try {
        const result = await apiRequest("health");
        console.log("MTM-WHV API connected:", result);
        return result;
    } catch (error) {
        console.error("API connection failed:", error);
        throw error;
    }
}
