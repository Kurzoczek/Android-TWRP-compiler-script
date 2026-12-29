# Privacy scan policy

- GitHub Actions stops the audit if `SWARM_FORBIDDEN_IDENTIFIERS` is missing or contains no nonempty identifier. An explicitly configured owner-only secret is valid.
- Configure the secret in Settings → Secrets and variables → Actions. Separate entries with commas, semicolons or newlines. The repository owner is automatically included.
- Ordinary entries are strict case-insensitive Unicode-normalized substring matches, including within larger names and binary data.
- Use `word:examplealias` only for an explicitly chosen ambiguous alias where whole Unicode tokens are intended. It requires letter/mark/number boundaries, so a longer word containing the alias is not a match. Keep actual account names as strict entries. Common words that also match the desired token can still cause alarms; remove genuinely irrelevant aliases rather than broadly excluding files.
- In the tracked root `LICENSE` (case-insensitive file name), exactly one conventional `Copyright (c) YYYY OWNER` line may retain the GitHub repository owner's name; the rest of the file and all other identifiers are still scanned. The file itself is never rewritten. Symlinks, copies in arbitrary paths, and packaged files do not get this source-only exception.
- No secret values are printed. A passing run applies to the scanned revision and artifacts, not every prior release or the entire Git history.
- The scanner does not expose the secret to untrusted fork PRs. Those PRs cannot pass the secret-required gate until reviewed and tested in a trusted branch.
