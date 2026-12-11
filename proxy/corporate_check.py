import hashlib
import hmac
import json
from pathlib import Path


CONFIG_PATH = Path(__file__).with_name("corporate_config.json")


def load_config():
    with CONFIG_PATH.open("r", encoding="utf-8") as file:
        return json.load(file)


def is_corporate_password(password):
    config = load_config()

    for entry in config["password_hashes"]:
        salt = bytes.fromhex(entry["salt"])
        expected_hash = bytes.fromhex(entry["hash"])

        calculated_hash = hashlib.pbkdf2_hmac(
            entry["algorithm"],
            password.encode("utf-8"),
            salt,
            entry["iterations"]
        )

        if hmac.compare_digest(calculated_hash, expected_hash):
            return True

    return False
def is_corporate_domain(domain):
    config = load_config()

    domain = domain.lower().rstrip(".")

    for allowed_domain in config["corporate_domains"]:
        allowed_domain = allowed_domain.lower().rstrip(".")

        if domain == allowed_domain:
            return True

    return False