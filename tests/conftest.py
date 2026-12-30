import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from appinsights.identity import DEVICE, NETWORK, PERSONAL, SYSTEM, Fact  # noqa: E402


@pytest.fixture
def facts():
    """A made-up computer."""
    return [
        Fact("full_name", "Your full name", "Thandi Mokoena", PERSONAL, ""),
        Fact("user_name", "Windows user name", "Dell Latitude", PERSONAL, "", True),
        Fact("computer_name", "Computer name", "THANDI-PC", PERSONAL, "", True),
        Fact("machine_guid", "Windows machine ID", "3f2504e0-4f89-41d3-9a0c-0305e82c3301", DEVICE, "", True),
        Fact("bios_serial", "Computer serial number", "7XK2PQ3", DEVICE, "", True),
        Fact("mac_1", "Network card address (MAC): Wi-Fi", "A4-5E-60-C2-11-9F", DEVICE, "", True),
        Fact("ip_1", "Network address (IP): Wi-Fi", "192.168.1.23", NETWORK, ""),
        Fact("model", "Computer model", "Dell Latitude 5420", SYSTEM, ""),
        Fact("language", "Language", "en-ZA", SYSTEM, ""),
    ]
