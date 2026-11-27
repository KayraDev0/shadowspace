import { useOutletContext } from "react-router-dom";

import type { InvestigationDetail } from "@/lib/api/types";
import type {
  AsnFacts,
  DnsFacts,
  DomainFacts,
  EmailFacts,
  InternetDbFacts,
  SubdomainFacts,
  TakeoverFacts,
  TargetsFacts,
  TechFacts,
  TlsFacts,
  WebFacts,
  WildcardProbeFacts,
} from "@/lib/api/facts";

export function useCurrentInvestigation() {
  const investigation = useOutletContext<InvestigationDetail>();
  const facts = investigation.facts;
  return {
    investigation,
    domain: (facts.domain ?? {}) as DomainFacts,
    dns: (facts.dns ?? {}) as DnsFacts,
    email: (facts.email ?? {}) as EmailFacts,
    subdomain: (facts.subdomain ?? {}) as SubdomainFacts,
    targets: (facts.targets ?? {}) as TargetsFacts,
    wildcard: (facts.wildcard ?? {}) as WildcardProbeFacts,
    tls: (facts.tls ?? {}) as TlsFacts,
    web: (facts.web ?? {}) as WebFacts,
    tech: (facts.tech ?? {}) as TechFacts,
    internetdb: (facts.internetdb ?? {}) as InternetDbFacts,
    asn: (facts.asn ?? {}) as AsnFacts,
    takeover: (facts.takeover ?? {}) as TakeoverFacts,
  };
}
