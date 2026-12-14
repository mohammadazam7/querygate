"""What a policy edit changes for a folder of saved reports.

Run from the repository root:

    python examples/policy-review/review.py

The edit in after.toml gives the support role the cases table and takes customer
emails away from analysts. The script lists every report and role whose answer moved.
"""

from pathlib import Path

from querygate.policy_file import access_changes, load, load_queries

here = Path(__file__).parent
changes = access_changes(
    load_queries(here / "reports"), load(here / "before.toml"), load(here / "after.toml")
)
print("\n".join(changes) if changes else "no report changes for any role")
