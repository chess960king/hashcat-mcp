import subprocess
import os
from typing import Optional
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("hashcat-server")

# ── Known wordlists — LLM picks a name, server resolves the real path ─────────

WORDLISTS = {
    "10k-common": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/10k-most-common.txt"),
    "100k-ncsc": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt"),
    "xato-10k": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt"),
    "xato-100k": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt"),
    "xato-1m": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt"),
    "000webhost": os.path.expanduser(
        "~/SecLists/Passwords/Leaked-Databases/000webhost.txt"),
    "pwdb-1k": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/Pwdb_top-1000.txt"),
    "pwdb-10k": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/Pwdb_top-10000.txt"),
    "probable-12k": os.path.expanduser(
        "~/SecLists/Passwords/Common-Credentials/probable-v2_top-12000.txt"),
}

# ── TOOL 1: Identify Hash ─────────────────────────────────────────────────────

@mcp.tool()
def identify_hash(hash_value: str) -> str:
    """
    Identify the type of a password hash based on its format and length.
    Use this FIRST before attempting to crack any hash.
    Returns the hash algorithm name and the correct Hashcat -m mode number.
    """
    hash_value = hash_value.strip()
    length = len(hash_value)

    if hash_value.startswith("$2a$") or hash_value.startswith("$2b$"):
        return (
            "Algorithm: bcrypt | Hashcat mode: -m 3200 | "
            "WARNING: bcrypt is extremely slow on CPU. "
            "Use a small targeted wordlist or short mask only. "
            "Full rockyou attack could take days."
        )

    if hash_value.startswith("$6$"):
        return (
            "Algorithm: sha512crypt | Hashcat mode: -m 1800 | "
            "WARNING: slow on CPU. Use targeted wordlist."
        )

    if hash_value.startswith("$1$"):
        return "Algorithm: md5crypt | Hashcat mode: -m 500"

    if hash_value.startswith("$5$"):
        return "Algorithm: sha256crypt | Hashcat mode: -m 7400"

    if all(c in "0123456789abcdefABCDEF" for c in hash_value):
        if length == 32:
            return (
                "Algorithm: MD5 or NTLM | Hashcat mode: -m 0 (MD5) or -m 1000 (NTLM) | "
                "Both produce 32-char hex hashes. "
                "Use -m 0 for web/Linux hashes, -m 1000 for Windows login hashes. "
                "Fast algorithm — full wordlist + rules is feasible."
            )
        if length == 40:
            return "Algorithm: SHA-1 | Hashcat mode: -m 100 | Fast algorithm."
        if length == 64:
            return "Algorithm: SHA-256 | Hashcat mode: -m 1400 | Moderate speed."
        if length == 128:
            return "Algorithm: SHA-512 | Hashcat mode: -m 1700 | Moderate speed."

    return (
        f"Unknown hash format. Length: {length}, Value: {hash_value[:30]}... "
        "Cannot identify algorithm. Ask the user for more context about "
        "where this hash came from."
    )


# ── TOOL 2: List Wordlists ────────────────────────────────────────────────────

@mcp.tool()
def list_wordlists() -> str:
    """
    List available wordlists and rule files on this system.
    Returns wordlist NAMES to use in run_hashcat — NOT file paths.
    Always use the exact name shown here when calling run_hashcat.
    Do NOT use file paths — only use the short names listed here.
    """
    results = ["=== AVAILABLE WORDLISTS (use these NAMES in run_hashcat, not paths) ==="]

    found_any = False
    for name, path in WORDLISTS.items():
        if os.path.isfile(path):
            size_mb = os.path.getsize(path) / (1024 * 1024)
            results.append(f"  {name} ({size_mb:.1f} MB)")
            found_any = True

    if not found_any:
        results.append("  No wordlists found.")

    results.append("\n=== RULE FILES (use full path in run_hashcat) ===")
    rules_dir = "/usr/share/hashcat/rules"
    if os.path.exists(rules_dir):
        for f in sorted(os.listdir(rules_dir)):
            results.append(f"  {os.path.join(rules_dir, f)}")
    else:
        results.append("  No rule files found at /usr/share/hashcat/rules")

    return "\n".join(results)


# ── TOOL 3: Run Hashcat ───────────────────────────────────────────────────────

@mcp.tool()
def run_hashcat(
    hash_value: str,
    hash_mode: int,
    wordlist: str,
    attack_mode: int = 0,
    rules_file: Optional[str] = None,
    mask: Optional[str] = None,
    timeout: int = 60,
) -> str:
    """
    Run Hashcat to attempt cracking a password hash.

    Use this after identify_hash tells you the correct hash_mode.

    Parameters:
    - hash_value: the hash string to crack
    - hash_mode: Hashcat -m value (0=MD5, 1000=NTLM, 100=SHA1,
                 1400=SHA256, 3200=bcrypt, 1800=sha512crypt)
    - wordlist: wordlist NAME from list_wordlists (e.g. '10k-common',
                '100k-ncsc', '000webhost') — NOT a file path.
                Always use the short name, never a full path.
    - attack_mode: 0=dictionary, 0+rules=rule-based, 6=hybrid(word+mask),
                   3=mask only
    - rules_file: full path to .rule file (only for rule-based attacks).
                  Always use the FULL path, never just the filename.
                  Available rules:
                    /usr/share/hashcat/rules/best66.rule
                    /usr/share/hashcat/rules/rockyou-30000.rule
                    /usr/share/hashcat/rules/d3ad0ne.rule
    - mask: Hashcat mask string e.g. ?u?l?l?l?d?d?d?d
            (only for mask attack -a 3 or hybrid -a 6)
    - timeout: stop after this many seconds (default 60)

    Attack strategy — follow this order:
    1. dictionary attack (attack_mode=0, wordlist='10k-common')
    2. rule-based (attack_mode=0, wordlist='100k-ncsc',
                   rules_file='/usr/share/hashcat/rules/best66.rule')
    3. hybrid word+digits (attack_mode=6, wordlist='100k-ncsc', mask='?d?d?d?d')
    4. larger wordlist (attack_mode=0, wordlist='000webhost')
    5. mask only (attack_mode=3) if password structure is known

    For bcrypt/slow hashes: skip straight to small wordlist or targeted mask.
    """

    # Step 1: write hash to a temp file
    hash_file = "/tmp/hashcat_target.hash"
    with open(hash_file, "w") as f:
        f.write(hash_value.strip() + "\n")

    # Step 2: check potfile first — already cracked?
    show_cmd = ["hashcat", "-m", str(hash_mode), hash_file, "--show"]
    show_result = subprocess.run(
        show_cmd, capture_output=True, text=True
    )
    if show_result.stdout.strip():
        lines = show_result.stdout.strip().split("\n")
        for line in lines:
            if ":" in line:
                parts = line.split(":")
                password = parts[-1]
                return (
                    f"ALREADY CRACKED (from cache): {password}\n"
                    f"Hash: {hash_value}\n"
                    f"Password: {password}"
                )

    # Step 3: resolve wordlist name to real path
    resolved_wordlist = WORDLISTS.get(wordlist)
    if resolved_wordlist and os.path.isfile(resolved_wordlist):
        wordlist_path = resolved_wordlist
    elif os.path.isfile(wordlist):
        wordlist_path = wordlist
    else:
        available = [n for n, p in WORDLISTS.items() if os.path.isfile(p)]
        return (
            f"ERROR: Unknown wordlist '{wordlist}'. "
            f"Available wordlist names: {', '.join(available)}. "
            f"Call list_wordlists to see options and use the exact name shown."
        )

    # Step 4: build the hashcat command
    cmd = [
        "hashcat",
        "-m", str(hash_mode),
        "-a", str(attack_mode),
        hash_file,
        "--runtime", str(timeout),
        "--potfile-path", "/tmp/hashcat.potfile",
        "--force",
        "--quiet",
    ]

    # add wordlist (needed for attack modes 0, 6, 7)
    if attack_mode in [0, 6, 7]:
        cmd.append(wordlist_path)

    # add rules file (for rule-based attacks)
    if rules_file:
        if not os.path.exists(rules_file):
            return (
                f"ERROR: Rules file not found at path: {rules_file}\n"
                f"Available rules are in /usr/share/hashcat/rules/\n"
                f"Use full path e.g. /usr/share/hashcat/rules/best66.rule"
            )
        cmd.extend(["-r", rules_file])

    # add mask (for mask attack -a 3 or hybrid -a 6)
    if mask and attack_mode in [3, 6, 7]:
        cmd.append(mask)

    # Step 5: run hashcat
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )
    except subprocess.TimeoutExpired:
        return (
            f"TIMEOUT: Hashcat ran for {timeout} seconds without cracking the hash.\n"
            f"Suggestion: try a different attack mode or wordlist."
        )
    except Exception as e:
        return f"ERROR running Hashcat: {str(e)}"

    # Step 6: check potfile for result
    potfile = "/tmp/hashcat.potfile"
    if os.path.exists(potfile):
        with open(potfile, "r") as f:
            for line in f:
                if hash_value.strip().lower() in line.lower():
                    password = line.strip().split(":")[-1]
                    return (
                        f"SUCCESS: Hash cracked!\n"
                        f"Hash: {hash_value}\n"
                        f"Password: {password}\n"
                        f"Attack used: mode {attack_mode}"
                        + (f" with rules {rules_file}" if rules_file else "")
                        + (f" with mask {mask}" if mask else "")
                    )

    # Step 7: not cracked
    return (
        f"NOT CRACKED: Hash was not found within {timeout} seconds.\n"
        f"Attack tried: mode {attack_mode}, wordlist: {wordlist}\n"
        f"Suggestions:\n"
        f"  - Try rule-based: attack_mode=0, wordlist='100k-ncsc', "
        f"rules_file=/usr/share/hashcat/rules/best66.rule\n"
        f"  - Try hybrid: attack_mode=6, wordlist='100k-ncsc', mask=?d?d?d?d\n"
        f"  - Try larger wordlist: '000webhost' or 'xato-1m'\n"
        f"  - Try mask attack if password structure is known\n"
        f"  - Increase timeout if hash algorithm is slow"
    )

    # ── TOOL 4: Crack Batch ───────────────────────────────────────────────────────

@mcp.tool()
def crack_batch(hash_file_path: str, hash_mode: int, timeout_per_hash: int = 60) -> str:
    """
    Crack multiple password hashes from a file in one session.

    Use this when the user provides a file containing multiple hashes.
    Automatically runs the full escalation chain on each hash and returns
    a structured audit summary.

    Supported file formats:
    - One hash per line: 482c811da5d5b4bc6d497ffa98491e38
    - username:hash format: admin:482c811da5d5b4bc6d497ffa98491e38

    Parameters:
    - hash_file_path: full path to the file containing hashes
    - hash_mode: Hashcat -m value for ALL hashes in the file
                 (0=MD5, 1000=NTLM, 100=SHA1, 1400=SHA256)
                 All hashes in the file must be the same algorithm.
    - timeout_per_hash: seconds to spend on each hash (default 60)

    Returns a summary showing cracked/total counts and recovered passwords.
    Results are automatically saved to results/session_log.json
    """
    import json
    import datetime

    # Step 1: validate file exists
    if not os.path.isfile(hash_file_path):
        return f"ERROR: Hash file not found at: {hash_file_path}"

    # Step 2: parse hashes from file
    hashes = []       # list of (username_or_None, hash_value)
    with open(hash_file_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # handle username:hash format
            if ":" in line:
                parts = line.split(":", 1)
                username = parts[0]
                hash_value = parts[1].strip()
            else:
                username = None
                hash_value = line
            if hash_value:
                hashes.append((username, hash_value))

    if not hashes:
        return "ERROR: No valid hashes found in file."

    total = len(hashes)
    results = []
    cracked_count = 0

    # escalation wordlist sequence — same logic as run_hashcat
    escalation_steps = [
        {"attack_mode": 0, "wordlist": "10k-common",  "rules": None,      "mask": None},
        {"attack_mode": 0, "wordlist": "100k-ncsc",   "rules": "/usr/share/hashcat/rules/best66.rule", "mask": None},
        {"attack_mode": 6, "wordlist": "100k-ncsc",   "rules": None,      "mask": "?d?d?d?d"},
        {"attack_mode": 0, "wordlist": "000webhost",  "rules": None,      "mask": None},
    ]

    print(f"\n[BATCH] Starting batch crack of {total} hashes...")

    for idx, (username, hash_value) in enumerate(hashes):
        label = f"{username}:{hash_value}" if username else hash_value
        print(f"[BATCH] ({idx+1}/{total}) Cracking: {label[:50]}")

        cracked_password = None
        attack_used = None

        # write single hash to temp file
        hash_file = "/tmp/hashcat_batch.hash"
        with open(hash_file, "w") as f:
            f.write(hash_value.strip() + "\n")

        # check potfile first
        show_cmd = ["hashcat", "-m", str(hash_mode), hash_file, "--show"]
        show_result = subprocess.run(show_cmd, capture_output=True, text=True)
        if show_result.stdout.strip():
            for line in show_result.stdout.strip().split("\n"):
                if ":" in line:
                    cracked_password = line.split(":")[-1]
                    attack_used = "cached (potfile)"
                    break

        # run escalation chain if not in potfile
        if not cracked_password:
            for step in escalation_steps:
                wordlist_name = step["wordlist"]
                wordlist_path = WORDLISTS.get(wordlist_name)

                if not wordlist_path or not os.path.isfile(wordlist_path):
                    continue

                cmd = [
                    "hashcat",
                    "-m", str(hash_mode),
                    "-a", str(step["attack_mode"]),
                    hash_file,
                    "--runtime", str(timeout_per_hash),
                    "--potfile-path", "/tmp/hashcat_batch.potfile",
                    "--force",
                    "--quiet",
                    wordlist_path,
                ]

                if step["rules"] and os.path.exists(step["rules"]):
                    cmd.extend(["-r", step["rules"]])

                if step["mask"] and step["attack_mode"] in [3, 6, 7]:
                    cmd.append(step["mask"])

                try:
                    subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=timeout_per_hash + 10)
                except subprocess.TimeoutExpired:
                    pass
                except Exception:
                    continue

                # check potfile for this hash
                potfile = "/tmp/hashcat_batch.potfile"
                if os.path.exists(potfile):
                    with open(potfile, "r") as pf:
                        for pline in pf:
                            if hash_value.strip().lower() in pline.lower():
                                cracked_password = pline.strip().split(":")[-1]
                                attack_used = (
                                    f"mode {step['attack_mode']} "
                                    f"wordlist={wordlist_name}"
                                    + (f" rules={step['rules']}" if step["rules"] else "")
                                    + (f" mask={step['mask']}" if step["mask"] else "")
                                )
                                break

                if cracked_password:
                    break

        # record result
        entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "username": username,
            "hash": hash_value,
            "hash_mode": hash_mode,
            "cracked": cracked_password is not None,
            "password": cracked_password,
            "attack_used": attack_used,
        }
        results.append(entry)

        if cracked_password:
            cracked_count += 1
            status = f"CRACKED → {cracked_password}"
        else:
            status = "NOT CRACKED"

        print(f"[BATCH]   {status}")

    # save results to session log
    log_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "results", "session_log.json"
    )
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    # load existing log if present
    existing = []
    if os.path.exists(log_path):
        try:
            with open(log_path, "r") as f:
                existing = json.load(f)
        except Exception:
            existing = []

    existing.extend(results)
    with open(log_path, "w") as f:
        json.dump(existing, f, indent=2)

    # build summary
    not_cracked = total - cracked_count
    crack_rate = (cracked_count / total * 100) if total > 0 else 0

    summary_lines = [
        f"{'='*50}",
        f"BATCH CRACK SUMMARY",
        f"{'='*50}",
        f"Total hashes:   {total}",
        f"Cracked:        {cracked_count} ({crack_rate:.1f}%)",
        f"Not cracked:    {not_cracked}",
        f"{'='*50}",
        f"RESULTS:",
    ]

    for r in results:
        if r["username"]:
            label = f"{r['username']}"
        else:
            label = r["hash"][:20] + "..."

        if r["cracked"]:
            summary_lines.append(f"  ✓ {label} → {r['password']}")
        else:
            summary_lines.append(f"  ✗ {label} → not cracked")

    summary_lines.append(f"{'='*50}")
    summary_lines.append(f"Full results saved to: {log_path}")

    return "\n".join(summary_lines)

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    mcp.run()