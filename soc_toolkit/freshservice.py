import os
import requests


def create_incident_ticket(subject: str, description: str, email: str, priority: int = 2, status: int = 2) -> dict:
    """Create a security incident ticket in Freshservice via REST API v2."""
    domain = os.environ.get("FRESHSERVICE_DOMAIN")
    api_key = os.environ.get("FRESHSERVICE_API_KEY")
    if not domain or not api_key:
        raise RuntimeError("Set FRESHSERVICE_DOMAIN and FRESHSERVICE_API_KEY environment variables.")

    url = f"https://{domain}/api/v2/tickets"
    payload = {
        "subject": subject,
        "description": description,
        "email": email,
        "priority": priority,
        "status": status,
    }
    response = requests.post(url, auth=(api_key, "X"), json=payload, timeout=15)
    response.raise_for_status()
    return response.json()
