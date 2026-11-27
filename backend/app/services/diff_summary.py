"""One sentence per language: "3 new subdomains, 2 new findings (1 high), Email grade C → A"."""

from collections.abc import Sequence

from app.schemas.diff import DiffCounts, DiffSummary, GradeDiff

CATEGORY = {
    "tr": {
        "domain": "Alan adı",
        "dns": "DNS",
        "email": "E-posta",
        "subdomain": "Alt alan adları",
        "tls": "TLS",
        "web": "Web güvenliği",
        "exposure": "Açık portlar",
        "takeover": "Ele geçirme adayları",
    },
    "en": {
        "domain": "Domain",
        "dns": "DNS",
        "email": "Email",
        "subdomain": "Subdomains",
        "tls": "TLS",
        "web": "Web security",
        "exposure": "Open ports",
        "takeover": "Takeover candidates",
    },
}
# Turkish nouns stay singular after a number.
_ASSET_TR = {
    "subdomain": "alt alan adı",
    "ip": "IP adresi",
    "cert": "sertifika",
    "technology": "teknoloji",
    "mx": "e-posta sunucusu",
    "ns": "ad sunucusu",
    "txt": "TXT kaydı",
    "asn": "ağ (ASN)",
    "domain": "alan adı",
}
_ASSET_EN = {
    "subdomain": ("subdomain", "subdomains"),
    "ip": ("IP address", "IP addresses"),
    "cert": ("certificate", "certificates"),
    "technology": ("technology", "technologies"),
    "mx": ("mail server", "mail servers"),
    "ns": ("name server", "name servers"),
    "txt": ("TXT record", "TXT records"),
    "asn": ("network (ASN)", "networks (ASN)"),
    "domain": ("domain", "domains"),
}
_SEVERITY = {
    "tr": {
        "critical": "kritik",
        "high": "yüksek",
        "medium": "orta",
        "low": "düşük",
        "info": "bilgi",
    },
    "en": {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
    },
}
_ORDER = ["subdomain", "ip", "cert", "technology", "mx", "ns", "txt", "asn", "domain"]
_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_GRADE_NONE = {"tr": "yok", "en": "none"}


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _new_assets(lang: str, counts: dict[str, int]) -> list[str]:
    parts = []
    for key in sorted(counts, key=lambda k: _ORDER.index(k) if k in _ORDER else 99):
        count = counts[key]
        if lang == "tr":
            parts.append(f"{count} yeni {_ASSET_TR.get(key, key)}")
        else:
            one, many = _ASSET_EN.get(key, (key, key))
            parts.append(_plural(count, f"new {one}", f"new {many}"))
    return parts


def _sentence(
    lang: str, counts: DiffCounts, grades: Sequence[GradeDiff], method_known: bool
) -> str:
    tr = lang == "tr"
    parts = _new_assets(lang, counts.assets_new)
    gone = sum(counts.assets_gone.values())
    if gone:
        parts.append(f"{gone} varlık kayboldu" if tr else f"{gone} asset{'s' * (gone != 1)} gone")
    changed = sum(counts.assets_changed.values())
    if changed:
        parts.append(
            f"{changed} varlıkta değişiklik"
            if tr
            else f"{changed} changed asset{'s' * (changed != 1)}"
        )

    new = counts.findings_new.model_dump()
    total_new = sum(new.values())
    if total_new:
        serious = [f"{new[s]} {_SEVERITY[lang][s]}" for s in _SEVERITIES[:2] if new.get(s)]
        detail = f" ({', '.join(serious)})" if serious else ""
        noun = "yeni bulgu" if tr else ("new finding" if total_new == 1 else "new findings")
        parts.append(f"{total_new} {noun}{detail}")
    if counts.findings_resolved:
        n = counts.findings_resolved
        parts.append(f"{n} bulgu düzeldi" if tr else f"{n} finding{'s' * (n != 1)} resolved")
    if counts.findings_severity_changed:
        n = counts.findings_severity_changed
        parts.append(
            f"{n} bulgunun seviyesi değişti" if tr else f"{n} severity change{'s' * (n != 1)}"
        )

    for grade in grades:
        if grade.comparable and grade.before != grade.after:
            name = CATEGORY[lang].get(grade.category, grade.category)
            before = grade.before.value if grade.before else _GRADE_NONE[lang]
            after = grade.after.value if grade.after else _GRADE_NONE[lang]
            parts.append(
                f"{name} notu {before} → {after}" if tr else f"{name} grade {before} → {after}"
            )

    if not parts:
        text = (
            "Karşılaştırılabilen verilerde değişiklik yok"
            if tr
            else "No changes in what could be compared"
        )
    else:
        text = ", ".join(parts)
        text = text[0].upper() + text[1:]
    unsure = counts.assets_not_comparable + counts.findings_not_comparable
    if unsure:
        text += (
            f"; {unsure} öğe karşılaştırılamadı"
            if tr
            else f"; {unsure} item{'s' * (unsure != 1)} could not be compared"
        )
    finding_changes = (
        sum(counts.findings_new.model_dump().values())
        + counts.findings_resolved
        + counts.finding_assets_added
        + counts.finding_assets_removed
    )
    if not method_known and finding_changes:
        text += (
            "; eski taramanın toplama yöntemi kayıtlı değil, bulgu farklarının bir kısmı "
            "yöntem değişikliğinden kaynaklanabilir"
            if tr
            else "; the older scan did not record its collection method, so some finding "
            "changes may come from a changed method"
        )
    return text + "."


def summarize(
    counts: DiffCounts, grades: Sequence[GradeDiff], *, method_known: bool = True
) -> DiffSummary:
    return DiffSummary(
        text_tr=_sentence("tr", counts, grades, method_known),
        text_en=_sentence("en", counts, grades, method_known),
        counts=counts,
    )
