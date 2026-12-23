"""Guards against someone loosening the VM by accident."""

from pathlib import Path

import yaml

INFRA = Path(__file__).parent.parent / "infra"
CONFIG = yaml.safe_load((INFRA / "vm.yaml").read_text())


def test_vm_is_cut_off_from_the_mac():
    assert CONFIG["plain"] is True
    assert CONFIG["vmType"] == "vz"
    assert CONFIG["mounts"] == []
    assert CONFIG["ssh"] == {"loadDotSSHPubKeys": False, "forwardAgent": False}
    assert CONFIG["networkOpts"]["hostLoopback"] is False


def test_only_one_port_and_only_on_localhost():
    (forward,) = CONFIG["portForwards"]
    assert forward["static"] is True
    assert forward["hostIP"] == forward["guestIP"] == "127.0.0.1"


def test_agreed_size():
    assert (CONFIG["cpus"], CONFIG["memory"], CONFIG["disk"]) == (2, "4GiB", "20GiB")


def test_the_firewall_is_loaded_before_any_step_that_can_fail():
    script = (INFRA / "deploy.sh").read_text()
    assert script.index("nft -f") < min(script.index(step) for step in ("useradd", "systemctl", "psql", "/opt/blast"))
