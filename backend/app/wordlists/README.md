# Bundled Tier 2 wordlists

Used only by the Tier 2 collectors (`dns_bruteforce`, `permutation`), which run only for
domains whose ownership was verified. Set `TIER2_WORDLIST` to use your own brute-force list
instead of `subdomains-top2000.txt` (see the README, "Tier 2").

| File | Source | License | Changes |
|---|---|---|---|
| `subdomains-top2000.txt` | [SecLists](https://github.com/danielmiessler/SecLists) `Discovery/DNS/subdomains-top1million-5000.txt`, commit `6becb9c84a7e32f1f1a98f81bda11d8f34725d03` | MIT, © 2018 Daniel Miessler (`LICENSE-SecLists`) | Entries with more than one label (such as `www.test`) removed, duplicates removed, first 2,000 kept in the original order |
| `permutation-words.txt` | [altdns](https://github.com/infosec-au/altdns) `words.txt`, commit `6728272cbda8b8ceca4d59f4398e81df921853f2` | Apache-2.0, © 2016 Shubham Shah (`LICENSE-altdns`) | Unchanged apart from removing duplicates (none found) |

The altdns repository has no NOTICE file. GPL-licensed lists (dnsrecon, fierce) are not
bundled; you can still pass one with `TIER2_WORDLIST` for your own use.
