"""Translates technical security findings into plain, everyday language."""
import re

CATEGORIES = [
    {
        "id": "connection",
        "title": "Connection & Trust",
        "subtitle": "Keeps visitor traffic locked and proves your site is authentic.",
    },
    {
        "id": "shields",
        "title": "Browser Attack Shields",
        "subtitle": "Rules that stop scammers from sneaking fake buttons or scripts onto your page.",
    },
    {
        "id": "privacy",
        "title": "Privacy & Visitor Sessions",
        "subtitle": "Protects login cookies, private page links, and device permissions.",
    },
    {
        "id": "email",
        "title": "Email Impersonation Defense",
        "subtitle": "Stops scammers from sending fake emails pretending to be your business.",
    },
]

GUIDE = {
    "https": {
        "category": "connection",
        "friendly_title": "Private Locked Connection",
        "technical_name": "HTTPS & HTTP Redirect",
        "analogy": "Like mailing letters in a locked armored envelope instead of on an open postcard.",
        "who_fixes": "Hosting panel / Web developer",
        "effort": "Quick (~5 min)",
    },
    "tls": {
        "category": "connection",
        "friendly_title": "Website ID & Encryption Health",
        "technical_name": "TLS Certificate & Protocol",
        "analogy": "Like your website's official passport—browsers check it to prove you're real and it hasn't expired.",
        "who_fixes": "Hosting panel",
        "effort": "Quick (~5 min)",
    },
    "hsts": {
        "category": "connection",
        "friendly_title": "Always Use the Locked Door",
        "technical_name": "HSTS (Strict-Transport-Security)",
        "analogy": "Like telling browsers: 'Don't try the unlocked back door—always jump straight to the locked entrance.'",
        "who_fixes": "Web developer / Hosting panel",
        "effort": "Quick (~5 min)",
    },
    "csp": {
        "category": "shields",
        "friendly_title": "Approved-Scripts Guest List",
        "technical_name": "Content Security Policy (CSP)",
        "analogy": "Like a bouncer holding a guest list—only trusted code is allowed to run on your website.",
        "who_fixes": "Web developer",
        "effort": "Test carefully (~30+ min)",
    },
    "clickjacking": {
        "category": "shields",
        "friendly_title": "Fake-Button / Embedding Shield",
        "technical_name": "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        "analogy": "Like preventing scam sites from laying invisible fake buttons on top of your real website.",
        "who_fixes": "Web developer",
        "effort": "Quick (~5 min)",
    },
    "xcto": {
        "category": "shields",
        "friendly_title": "No File-Type Guessing",
        "technical_name": "X-Content-Type-Options: nosniff",
        "analogy": "Like telling browsers: 'Trust the label on the box—never guess what's inside and run it.'",
        "who_fixes": "Web developer",
        "effort": "Quick (~2 min)",
    },
    "cookies": {
        "category": "privacy",
        "friendly_title": "Visitor Login Wristband Safety",
        "technical_name": "Cookie Security Flags (Secure / HttpOnly / SameSite)",
        "analogy": "Like giving visitors tamper-proof wristbands so thieves can't copy them and pretend to be logged in.",
        "who_fixes": "Web developer",
        "effort": "Moderate (~15 min)",
    },
    "referrer": {
        "category": "privacy",
        "friendly_title": "Hide Full Links When Leaving",
        "technical_name": "Referrer-Policy",
        "analogy": "Like tearing off your private address before handing a visitor off to another website.",
        "who_fixes": "Web developer",
        "effort": "Quick (~2 min)",
    },
    "permissions": {
        "category": "privacy",
        "friendly_title": "Camera, Mic & GPS Lock",
        "technical_name": "Permissions-Policy",
        "analogy": "Like keeping office doors locked so surprise plug-ins can't turn on a visitor's camera or location.",
        "who_fixes": "Web developer",
        "effort": "Quick (~5 min)",
    },
    "spf": {
        "category": "email",
        "friendly_title": "Approved Mail Senders List",
        "technical_name": "SPF DNS Record",
        "analogy": "Like giving Gmail and Outlook an official list of mail carriers allowed to deliver letters under your name.",
        "who_fixes": "Domain / DNS manager",
        "effort": "Quick (~10 min)",
    },
    "dmarc": {
        "category": "email",
        "friendly_title": "Fake-Email Blocking Rule",
        "technical_name": "DMARC DNS Policy",
        "analogy": "Like telling Gmail and Outlook: 'If someone sends a fake email pretending to be us, spam or block it.'",
        "who_fixes": "Domain / DNS manager",
        "effort": "Moderate (~15 min)",
    },
}


def _explain_csp_weaknesses(raw_text: str) -> str:
    notes = []
    low = raw_text.lower()
    if "unsafe-inline" in low:
        notes.append("it still lets inline scripts embedded inside the page run freely")
    if "unsafe-eval" in low:
        notes.append("it allows code to dynamically generate and run new scripts")
    if "wildcard" in low:
        notes.append("it trusts scripts from almost any site on the internet")
    if "data:" in low:
        notes.append("it allows disguised scripts stored inside 'data:' links")
    return "; ".join(notes)


def _explain_cookie_flags(raw_detail: str) -> str:
    tips = []
    if "Secure" in raw_detail:
        tips.append("Secure means the cookie only travels over encrypted HTTPS")
    if "HttpOnly" in raw_detail:
        tips.append("HttpOnly hides the cookie from sneaky browser scripts")
    if "SameSite" in raw_detail:
        tips.append("SameSite stops other websites from tricking browsers into reusing it")
    return " • ".join(tips)


def _human_copy(f: dict) -> dict:
    """Return verdict, impact, and action_step in plain non-technical English."""
    key = f["check_key"]
    status = f["status"]
    exp = f.get("explanation", "")
    ev = f.get("evidence", "")

    if status == "Inconclusive":
        code_m = re.search(r"HTTP (\d+)|code (\d+)", exp)
        code = (code_m.group(1) or code_m.group(2)) if code_m else None
        reason = (f"The website responded with error {code} (it may block automated scanners or be busy)."
                  if code else "The website didn't give us a clean answer on this check.")
        return {
            "verdict": "Could not confirm this check right now",
            "impact": f"{reason} This does NOT automatically mean something is broken.",
            "action_step": "Try scanning again later, or ask your developer to double-check it manually.",
        }

    if status == "N/A":
        if key == "cookies":
            return {
                "verdict": "Not applicable — no active cookies were handed out",
                "impact": "Your home page didn't store any active visitor cookies, so nothing needs locking down here (and it isn't counted against your score).",
                "action_step": "No action needed—unless you have a separate login page that uses cookies.",
            }
        return {
            "verdict": "Not applicable for a raw IP address",
            "impact": "Email protection records only exist on domain names (like mybusiness.com), not bare IP numbers.",
            "action_step": "Scan your actual domain name to test email spoofing protection.",
        }

    # --- Check-specific plain English ---
    if key == "https":
        if status == "Pass":
            return {
                "verdict": "All good — visitor traffic is locked with HTTPS",
                "impact": "Passwords, contact forms, and orders are scrambled so people on public Wi-Fi can't spy on them.",
                "action_step": "Nothing to fix. Just keep automatic SSL renewal turned on.",
            }
        if status == "Warning":
            return {
                "verdict": "Halfway there — the unlocked (http://) version still opens",
                "impact": "HTTPS works, yet visitors who type the plain web address aren't automatically pushed to the safe locked version.",
                "action_step": "Turn on 'Force HTTPS' / automatic HTTP-to-HTTPS redirect in your hosting dashboard.",
            }
        return {
            "verdict": "Urgent — visitors connect without encryption",
            "impact": "Data sent to your site travels readable like a postcard, and browsers mark your site 'Not Secure'.",
            "action_step": "Enable a free SSL certificate (Let's Encrypt or your host's built-in SSL) and force HTTPS everywhere.",
        }

    if key == "tls":
        days_m = re.search(r"Expires in (-?\d+) day", ev)
        days = int(days_m.group(1)) if days_m else None
        ver_m = re.search(r"^(TLSv[\d.]+|SSLv[\d.]+)", ev)
        ver = ver_m.group(1) if ver_m else "modern TLS"
        if status == "Pass":
            d_txt = f" and is valid for {days} more days" if days is not None else ""
            return {
                "verdict": f"Valid security passport ({ver}){d_txt}",
                "impact": "Browsers trust that your website is authentic and encrypt the connection safely.",
                "action_step": "No action needed. Keep auto-renewal enabled (certificates expire frequently these days).",
            }
        if status == "Warning":
            if days is not None and days < 21:
                return {
                    "verdict": f"Renewal coming up soon — only {days} day(s) left",
                    "impact": "Once it expires, visitors get a big scary warning blocking them from opening your website.",
                    "action_step": "Log into your host and confirm auto-renewal is working, or renew it now.",
                }
            return {
                "verdict": f"Using an outdated lock ({ver})",
                "impact": "Older encryption standards have known weaknesses that modern attackers can exploit.",
                "action_step": "Ask your host or developer to switch off old TLS versions and allow only TLS 1.2 and 1.3.",
            }
        return {
            "verdict": "Security passport is expired or not trusted",
            "impact": "Browsers warn visitors to turn back immediately because the connection can't be trusted.",
            "action_step": "Renew or reinstall your SSL certificate through your hosting provider right away.",
        }

    if key == "hsts":
        if status == "Pass":
            return {
                "verdict": "Browsers are told to always stay on HTTPS",
                "impact": "Even on repeat visits over public Wi-Fi, attackers can't trick browsers into dropping to unsafe HTTP.",
                "action_step": "Nothing to fix right now.",
            }
        if status == "Warning":
            if "only lasts" in exp:
                d_m = re.search(r"only lasts (\d+) day", exp)
                d_txt = f"{d_m.group(1)} day(s)" if d_m else "a short time"
                return {
                    "verdict": f"Rule exists, but expires too quickly ({d_txt})",
                    "impact": "Browsers forget the 'always use HTTPS' instruction too soon. The recommended period is 1 full year.",
                    "action_step": "Ask your developer to bump the HSTS duration up to 1 year (code snippet below).",
                }
            return {
                "verdict": "Rule is present, but currently switched off or unreadable",
                "impact": "Because the value is zero or incomplete, browsers safely ignore it—leaving first visits unprotected.",
                "action_step": "Ask your developer to fix the HSTS setting using the snippet in the technical section below.",
            }
        return {
            "verdict": "Missing the 'always use HTTPS' instruction",
            "impact": "If someone types your domain name on shady Wi-Fi, an attacker might intercept that very first moment before HTTPS kicks in.",
            "action_step": "Once every page works over HTTPS, ask your developer to enable HSTS (copy-paste fix below).",
        }

    if key == "csp":
        if status == "Pass":
            return {
                "verdict": "Script guest list is active and reasonably tight",
                "impact": "Even if a hacker sneaks a malicious snippet onto a page, the browser knows to refuse running unknown scripts.",
                "action_step": "Nothing urgent. Re-check this rule whenever you add new analytics, chat widgets, or ads.",
            }
        if status == "Warning":
            if "Report-Only" in exp:
                return {
                    "verdict": "Guest list is in 'practice mode' only (not blocking yet)",
                    "impact": "It takes notes when suspicious scripts run, but lets them execute anyway.",
                    "action_step": "Once your developer verifies nothing breaks, switch the policy from test mode to active enforcement.",
                }
            if "neither script-src nor default-src" in exp:
                return {
                    "verdict": "Policy exists, but doesn't restrict scripts yet",
                    "impact": "It covers minor rules (like embedding), leaving your site open to injected malicious JavaScript.",
                    "action_step": "Ask your developer to add strict script-loading rules to the policy.",
                }
            weak_m = re.search(r"weakened by:\s*(.+?)\.?$", exp)
            extra = _explain_csp_weaknesses(weak_m.group(1)) if weak_m else "some overly broad permissions"
            return {
                "verdict": "Guest list is active, but leaves a few doors propped open",
                "impact": f"Right now, {extra}. That weakens how well it stops rogue scripts.",
                "action_step": "Share the technical details below with your developer so they can tighten the script rules safely.",
            }
        return {
            "verdict": "No script guest list is set up",
            "impact": "If an attacker finds a bug to slip malicious code onto your site, visitors' browsers will run it without questioning where it came from.",
            "action_step": "Ask your developer to test and add a Content Security Policy (start carefully so widgets don't break).",
        }

    if key == "clickjacking":
        if status == "Pass":
            return {
                "verdict": "Other websites are blocked from framing your pages",
                "impact": "Scammers can't secretly put your site inside an invisible box to steal clicks or trick users.",
                "action_step": "No action needed.",
            }
        if status == "Warning":
            return {
                "verdict": "Embedding rule is set too loosely or uses an old format",
                "impact": "Modern browsers may ignore outdated rules, or allow any website to embed yours.",
                "action_step": "Ask your developer to replace it with a clean modern rule (snippet below).",
            }
        return {
            "verdict": "Other websites can embed your site invisibly",
            "impact": "A scammer could disguise your buttons beneath fake ones (called clickjacking) so visitors click things they didn't mean to.",
            "action_step": "Ask your developer to add the one-line clickjacking block shown below.",
        }

    if key == "xcto":
        if status == "Pass":
            return {
                "verdict": "Browsers strictly follow your file labels",
                "impact": "Reduces the chance of a harmless-looking image or upload being treated as runnable code.",
                "action_step": "No action needed.",
            }
        if status == "Warning":
            return {
                "verdict": "Protection rule is present, but misspelled/wrong value",
                "impact": "Browsers only enforce it when it is set exactly to 'nosniff'.",
                "action_step": "Ask your developer to fix the value using the one-line snippet below.",
            }
        return {
            "verdict": "Missing file-type protection (easy quick win)",
            "impact": "On older or quirky setups, a browser might guess what a file is and accidentally run it as code.",
            "action_step": "Ask your developer to paste the 1-line fix below—it won't break your site.",
        }

    if key == "referrer":
        tok_m = re.search(r"'([^']+)'", exp)
        tok = tok_m.group(1) if tok_m else "default"
        if status == "Pass":
            return {
                "verdict": "Private page links are kept confidential",
                "impact": "When a visitor clicks an outside link, your full internal URL isn't needlessly shared.",
                "action_step": "No action needed.",
            }
        if status == "Warning":
            return {
                "verdict": f"Current setting ('{tok}') shares full page links",
                "impact": "External websites could see search words, account IDs, or private codes inside the URL visitors came from.",
                "action_step": "Ask your developer to switch to the safer default snippet below.",
            }
        return {
            "verdict": "No link-privacy rule is explicitly set",
            "impact": "You're relying on each visitor's browser default rather than explicitly protecting full URLs.",
            "action_step": "Easy 1-line upgrade—share the snippet below with your developer.",
        }

    if key == "permissions":
        if status == "Pass":
            return {
                "verdict": "Browser hardware features (camera/mic/GPS) are controlled",
                "impact": "Even if a third-party widget gets hacked, it can't unexpectedly request restricted device features.",
                "action_step": "No action needed.",
            }
        return {
            "verdict": "Device features aren't explicitly locked down",
            "impact": "If a third-party script on your page is compromised, nothing at the browser level tells it 'no camera, mic, or location.'",
            "action_step": "Low urgency—ask your developer to disable features your site doesn't use (snippet below).",
        }

    if key == "cookies":
        if status == "Pass":
            return {
                "verdict": "All active cookies carry proper safety locks",
                "impact": "Visitor sessions are protected against interception, script theft, and cross-site reuse.",
                "action_step": "No action needed.",
            }
        detail_m = re.search(r"missing safety flags:\s*(.+?)\.?$", exp)
        detail = detail_m.group(1) if detail_m else exp
        legend = _explain_cookie_flags(detail)
        return {
            "verdict": "Some visitor cookies are missing safety locks",
            "impact": f"Flagged: {detail}." + (f" ({legend}.)" if legend else ""),
            "action_step": "Ask your developer to lock down login/session cookies first (some harmless cookies like language choice don't need HttpOnly).",
        }

    if key == "spf":
        if status == "Pass":
            return {
                "verdict": "Your domain lists which mail servers are legitimate",
                "impact": "Email providers can spot strangers pretending to send messages from your business name.",
                "action_step": "No action needed unless you switch email providers.",
            }
        if status == "Warning":
            return {
                "verdict": "Your mail-sender rule is far too forgiving",
                "impact": "Right now your setting doesn't firmly reject unauthorized servers sending email using your domain.",
                "action_step": "Ask whoever manages your domain DNS (e.g., Namecheap, Cloudflare, GoDaddy) to tighten your SPF record.",
            }
        return {
            "verdict": "No approved mail-sender list found",
            "impact": "Scammers have an easier time sending fake invoices or phishing emails pretending to be from @yourbusiness.com.",
            "action_step": "Add an SPF record inside your domain DNS settings (your email provider gives you the exact line).",
        }

    if key == "dmarc":
        pol_m = re.search(r"p=([a-z]+)", ev, re.I)
        pol = pol_m.group(1).lower() if pol_m else "none"
        if status == "Pass":
            label = "blocking" if pol == "reject" else "sending to spam"
            return {
                "verdict": f"Fake emails pretending to be you are actively handled ({label})",
                "impact": "Your domain tells Gmail and Outlook not to let spoofed messages land cleanly in customers' inboxes.",
                "action_step": "No action needed.",
            }
        if status == "Warning":
            return {
                "verdict": f"Fake-email rule is in watch-only mode (p={pol})",
                "impact": "It sends you reports about spoofed mail, but still lets suspicious messages slip into people's inboxes.",
                "action_step": "Once you confirm your real emails arrive cleanly, change the policy from 'none' to 'quarantine' or 'reject'.",
            }
        return {
            "verdict": "No rule telling inboxes what to do with fake emails",
            "impact": "Without DMARC, scammers can impersonate your business email more easily in phishing attacks.",
            "action_step": "Add a basic DMARC record in your domain DNS settings (start with watch mode, then tighten to spam/block).",
        }

    return {
        "verdict": exp or "Check completed",
        "impact": f.get("why_it_matters", ""),
        "action_step": f.get("recommended_fix", ""),
    }


def enrich_findings(findings: list[dict]) -> list[dict]:
    """Attach plain-English fields to every finding while keeping all original keys."""
    for f in findings:
        meta = GUIDE.get(f["check_key"], {
            "category": "shields",
            "friendly_title": f["check_name"],
            "technical_name": f["check_name"],
            "analogy": "",
            "who_fixes": "Web developer",
            "effort": "Check manually",
        })
        copy = _human_copy(f)
        f.update({
            "category": meta["category"],
            "friendly_title": meta["friendly_title"],
            "technical_name": meta["technical_name"],
            "analogy": meta["analogy"],
            "who_fixes": meta["who_fixes"],
            "effort": meta["effort"],
            "verdict": copy["verdict"],
            "impact": copy["impact"],
            "action_step": copy["action_step"],
        })
    return findings


def build_verdict(score: int, grade: str, findings: list[dict]) -> dict:
    """Create a 3-second executive summary + top 3 priorities for non-technical readers."""
    sev_rank = {"High": 0, "Medium": 1, "Low": 2}
    stat_rank = {"Missing": 0, "Warning": 1}

    issues = [f for f in findings if f["status"] in ("Missing", "Warning")]
    issues.sort(key=lambda x: (sev_rank.get(x["severity"], 9), stat_rank.get(x["status"], 9)))
    top_priorities = [
        {
            "check_key": i["check_key"],
            "title": i["friendly_title"],
            "status": i["status"],
            "severity": i["severity"],
            "who_fixes": i["who_fixes"],
            "effort": i["effort"],
            "verdict": i["verdict"],
        }
        for i in issues[:3]
    ]

    if grade in ("A+", "A"):
        headline = "Strong security posture — only tiny polish left" if issues else "Rock-solid public security setup!"
        detail = "Your website covers the core public protections browsers look for. Check any remaining minor tips below."
    elif grade == "B":
        headline = "Good foundation — a few worthwhile upgrades"
        detail = "Your main lock is in place, though adding the missing browser shields below will protect visitors even better."
    elif grade == "C":
        headline = "Fair — several common protections are missing"
        detail = "Basics work, but attackers have easier paths than they should. Start with the top priorities listed below."
    elif grade == "D":
        headline = "Needs attention soon — key defenses are missing"
        detail = "Important safeguards are absent or misconfigured. Share this report with your developer or host soon."
    else:
        headline = "Urgent gaps found — fix the top items right away"
        detail = "A critical layer (like HTTPS encryption or certificate trust) needs immediate attention."

    return {
        "headline": headline,
        "detail": detail,
        "top_priorities": top_priorities,
    }