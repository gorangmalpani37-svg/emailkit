"""
Pattern learning database.

Learns email patterns per domain (e.g., acme.com uses first.last@).
Persists between runs so knowledge compounds over time.

After verifying john.doe@acme.com as valid → record that acme.com uses "first.last".
Next time any acme.com contact appears → generate email directly, skip verification.
"""

import json
import os
from dataclasses import dataclass

# Map pattern names to format strings
# These match the permutations in enrichment.py
PATTERNS = {
    "first.last": "{first}.{last}@{domain}",
    "flast": "{f}{last}@{domain}",
    "first": "{first}@{domain}",
    "firstlast": "{first}{last}@{domain}",
    "first_last": "{first}_{last}@{domain}",
    "f.last": "{f}.{last}@{domain}",
    "firstl": "{first}{l}@{domain}",
    "last.first": "{last}.{first}@{domain}",
}


@dataclass
class DomainPattern:
    pattern: str        # Pattern name from PATTERNS dict
    confirmed: int      # Number of times this pattern was confirmed
    catch_all: bool     # Whether domain is catch-all


class PatternDB:
    """Persistent pattern database. Learns email patterns per domain."""

    def __init__(self, path: str = "output/.pattern_db.json"):
        self.path = path
        self._data: dict[str, DomainPattern] = {}
        self._load()

    def _load(self):
        """Load pattern DB from disk."""
        if os.path.exists(self.path):
            try:
                with open(self.path, "r") as f:
                    raw = json.load(f)
                for domain, entry in raw.items():
                    self._data[domain] = DomainPattern(
                        pattern=entry.get("pattern", ""),
                        confirmed=entry.get("confirmed", 0),
                        catch_all=entry.get("catch_all", False),
                    )
            except (json.JSONDecodeError, KeyError):
                self._data = {}

    def save(self):
        """Save pattern DB to disk (atomic write)."""
        out_dir = os.path.dirname(self.path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

        data = {}
        for domain, p in self._data.items():
            data[domain] = {
                "pattern": p.pattern,
                "confirmed": p.confirmed,
                "catch_all": p.catch_all,
            }

        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)

    def get(self, domain: str) -> DomainPattern | None:
        """Get known pattern for a domain, or None if unknown."""
        return self._data.get(domain)

    def learn(self, domain: str, email: str, is_catch_all: bool = False):
        """Learn/confirm a pattern from a verified email.

        Args:
            domain: The company domain
            email: The verified email address
            is_catch_all: Whether the domain is catch-all
        """
        if is_catch_all:
            self._data[domain] = DomainPattern(
                pattern="catch_all",
                confirmed=1,
                catch_all=True,
            )
            return

        pattern_name = _identify_pattern(email, domain)
        if not pattern_name:
            return

        existing = self._data.get(domain)
        if existing and existing.pattern == pattern_name:
            existing.confirmed += 1
        else:
            self._data[domain] = DomainPattern(
                pattern=pattern_name,
                confirmed=1,
                catch_all=False,
            )

    def generate_email(self, first_name: str, last_name: str, domain: str) -> str | None:
        """Generate an email using the known pattern for a domain.

        Returns the email string, or None if no pattern is known.
        """
        entry = self._data.get(domain)
        if not entry or not entry.pattern or entry.pattern == "catch_all":
            return None

        template = PATTERNS.get(entry.pattern)
        if not template:
            return None

        first = first_name.lower().strip()
        last = last_name.lower().strip()
        f = first[0] if first else ""
        l = last[0] if last else ""

        return template.format(first=first, last=last, f=f, l=l, domain=domain)

    def is_confident(self, domain: str, threshold: int = 2) -> bool:
        """Whether we're confident enough in the pattern to skip verification."""
        entry = self._data.get(domain)
        return entry is not None and entry.confirmed >= threshold

    def is_catch_all(self, domain: str) -> bool:
        """Whether this domain is known to be catch-all."""
        entry = self._data.get(domain)
        return entry is not None and entry.catch_all

    @property
    def domains_count(self) -> int:
        return len(self._data)

    def stats(self) -> dict:
        """Return stats about the pattern DB."""
        total = len(self._data)
        catch_all = sum(1 for p in self._data.values() if p.catch_all)
        confident = sum(1 for p in self._data.values() if p.confirmed >= 2)
        pattern_dist = {}
        for p in self._data.values():
            pattern_dist[p.pattern] = pattern_dist.get(p.pattern, 0) + 1

        return {
            "total_domains": total,
            "catch_all_domains": catch_all,
            "confident_domains": confident,
            "pattern_distribution": pattern_dist,
        }


def _identify_pattern(email: str, domain: str) -> str | None:
    """Identify which pattern an email address matches.

    Returns the pattern name or None if no match.
    """
    local = email.split("@")[0] if "@" in email else ""
    if not local or not domain:
        return None

    # We need to reverse-engineer the pattern from the local part.
    # This works for most common patterns but can't handle all edge cases.
    # We'll match against known pattern structures.

    # Try each pattern — but we need first/last name context.
    # Since we don't have it here, we use structural matching.
    if "." in local:
        parts = local.split(".")
        if len(parts) == 2:
            if len(parts[0]) == 1:
                return "f.last"     # j.doe
            elif len(parts[1]) == 1:
                # Could be firstl with a dot? Unlikely. Probably last.first reversed check.
                pass
            else:
                # Two full words — either first.last or last.first
                # Default to first.last (60% of companies use this)
                return "first.last"
    elif "_" in local:
        return "first_last"
    elif len(local) >= 2:
        # No separator — could be: flast, first, firstlast, firstl
        # Can't determine without name context, so skip
        pass

    return None
