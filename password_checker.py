"""Password Strength Checker - a small command-line tool.

Run:  python password_checker.py
"""

import math
import string
from getpass import getpass
from pathlib import Path

COMMON_FILE = Path(__file__).with_name("common_passwords.txt")


def load_common_passwords(path=COMMON_FILE):
    """Load common passwords into a set (lowercase). Returns empty set if missing."""
    try:
        with open(path, encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        print(f"[warning] {path.name} not found - skipping common-password check.")
        return set()


def check_rules(password):
    """Return a dict of which rules the password satisfies."""
    return {
        "length_8": len(password) >= 8,
        "length_12": len(password) >= 12,
        "uppercase": any(c.isupper() for c in password),
        "lowercase": any(c.islower() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(c in string.punctuation for c in password),
    }


def pool_size(password):
    """Size of the character pool the password draws from."""
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)  # 32
    return size


def entropy_bits(password):
    """Estimated entropy: length * log2(pool size)."""
    size = pool_size(password)
    if size == 0:
        return 0.0
    return len(password) * math.log2(size)


def rate(password, common):
    """Return (rating, entropy, tips) for a password."""
    tips = []

    if password.lower() in common:
        return "Weak", entropy_bits(password), [
            "This is a very common password - attackers try it first. Pick something else."
        ]

    rules = check_rules(password)
    if not rules["length_8"]:
        tips.append("Use at least 8 characters.")
    if not rules["length_12"]:
        tips.append("Make it at least 12 characters.")
    if not rules["uppercase"]:
        tips.append("Add an uppercase letter.")
    if not rules["lowercase"]:
        tips.append("Add a lowercase letter.")
    if not rules["digit"]:
        tips.append("Add a number.")
    if not rules["symbol"]:
        tips.append("Add a symbol (e.g. !, @, #).")

    # Penalize obvious repetition like "aaaaaaaa"
    if len(password) > 0 and len(set(password)) <= len(password) // 3:
        tips.append("Avoid repeating the same characters.")

    bits = entropy_bits(password)
    if len(set(password)) <= len(password) // 3:
        bits *= 0.5

    if bits < 40:
        rating = "Weak"
    elif bits < 60:
        rating = "Medium"
    else:
        rating = "Strong"

    return rating, bits, tips


def main():
    common = load_common_passwords()
    print("=== Password Strength Checker ===")
    print("Your input is hidden and never stored. Press Enter on an empty line to quit.\n")

    while True:
        password = getpass("Enter a password to test: ")
        if not password:
            print("Goodbye!")
            break

        rating, bits, tips = rate(password, common)
        print(f"\nRating : {rating}")
        print(f"Entropy: {bits:.1f} bits")
        if tips:
            print("Tips:")
            for tip in tips:
                print(f"  - {tip}")
        else:
            print("Looks good - no suggestions.")
        print()


if __name__ == "__main__":
    main()
