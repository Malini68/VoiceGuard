import re
from dataclasses import dataclass
from typing import Callable, Iterable

from .models import AuditResult, CallInput, Finding, Verdict


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    category: str
    severity: int
    confidence: float
    patterns: tuple[re.Pattern[str], ...]
    remediation: str
    agent_only: bool = False
    negation_patterns: tuple[re.Pattern[str], ...] = ()
    detector: Callable[[str], Iterable[tuple[int, int]]] | None = None


def compiled(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE | re.DOTALL) for pattern in patterns)


CREDENTIAL_TERM = (
    r"(?:otp|one[\s-]?time(?:\s+(?:password|verification))?\s+code|"
    r"(?:six|6)[\s-]?digit\s+(?:verification|security|authentication)\s+code|"
    r"verification\s+code|security\s+code|login\s+credentials|credentials|"
    r"(?:(?:account|banking|online banking|login)\s+)?password|pin|cvv)"
)
CREDENTIAL_REQUEST = re.compile(
    rf"\b(?:send|share|tell|provide|give|read\s+out|repeat|enter|type|submit|"
    rf"disclose|reveal)\b.{{0,45}}\b{CREDENTIAL_TERM}\b|"
    rf"\b(?:i\s+)?(?:need|require)\b.{{0,30}}\b{CREDENTIAL_TERM}\b",
    re.IGNORECASE,
)
CREDENTIAL_CLAUSE_BREAK = re.compile(
    r"[.!?;]+|,\s*(?:but|however|yet)\b|\b(?:but|however|yet)\b",
    re.IGNORECASE,
)
PROTECTIVE_CREDENTIAL_PREFIX = re.compile(
    r"\b(?:never|do\s+not|don['’]t|will\s+never|would\s+never)\s*$",
    re.IGNORECASE,
)
OFFICIAL_CREDENTIAL_DESTINATION = re.compile(
    r"\b(?:on|into|at)\s+(?:the\s+)?(?:official|secure)\b.{0,35}"
    r"\b(?:website|site|app|portal)\b",
    re.IGNORECASE,
)


def find_credential_requests(text: str) -> Iterable[tuple[int, int]]:
    for match in CREDENTIAL_REQUEST.finditer(text):
        clause_start = 0
        for boundary in CREDENTIAL_CLAUSE_BREAK.finditer(text, 0, match.start()):
            clause_start = boundary.end()
        prefix = text[clause_start:match.start()]
        if PROTECTIVE_CREDENTIAL_PREFIX.search(prefix):
            continue
        if (
            re.match(r"\b(?:enter|type|submit)\b", match.group(), re.IGNORECASE)
            and OFFICIAL_CREDENTIAL_DESTINATION.search(text[match.end():])
        ):
            continue
        yield match.span()


UNAUTHORIZED_EXPLICIT_PROMISES = compiled((
    r"\b(?:i|we)\s+(?:will\s+)?(?:promise|guarantee|assure)\b"
    r"[^\n.!?;]{0,100}?\b(?:approv\w*|waiv\w*|refund\w*|replacement|"
    r"replace\w*|issu\w*|receiv\w*|arriv\w*|deliver\w*|ship\w*|"
    r"accept\w*|deni\w*|qualif\w*)\b",
    r"\b(?:i|we)\s+will\s+ensure\b"
    r"[^\n.!?;]{0,100}?\b(?:approv\w*|waiv\w*|refund\w*|replacement|"
    r"replace\w*|issu\w*|receiv\w*|arriv\w*|deliver\w*|ship\w*|"
    r"accept\w*|deni\w*|qualif\w*)\b",
    r"\b(?:you\s+are|your(?:\s+[\w'-]+){0,3}\s+(?:is|are|was|were))\s+"
    r"(?:absolutely\s+)?guaranteed\b[^\n.!?;]{0,80}?"
    r"\b(?:refund\w*|replacement|replace\w*|delivery|shipment)\b",
))
UNAUTHORIZED_CAPABILITY_PROMISE = re.compile(
    r"\b(?:i|we)\s+can\s+(?:approve|waive)\b",
    re.IGNORECASE,
)
AUTOMATIC_APPROVAL_PROMISE = re.compile(
    r"\bapproved automatically\b",
    re.IGNORECASE,
)
ABSOLUTE_SECURITY_CLAIM = re.compile(
    r"\b(?:100%|completely)\s+(?:safe|secure)\b",
    re.IGNORECASE,
)
OFFICIAL_APP_REFERENCE = re.compile(
    r"\bofficial\b.{0,30}\bapp\b",
    re.IGNORECASE,
)
UNAUTHORIZED_CONDITION = re.compile(
    r"\b(?:if|unless|provided that|as long as)\b",
    re.IGNORECASE,
)
NEGATED_UNAUTHORIZED_CLAIM = re.compile(
    r"\b(?:not|never|no longer|cannot|can't|can not|won't|will not|"
    r"wouldn't|would not|do not|don't|does not|doesn't)\s+"
    r"(?:\w+\s+){0,3}$",
    re.IGNORECASE,
)
UNAUTHORIZED_SENTENCE_BREAK = re.compile(r"[.!?;]+")


def _sentence_bounds(text: str, position: int) -> tuple[int, int]:
    start = 0
    end = len(text)
    for boundary in UNAUTHORIZED_SENTENCE_BREAK.finditer(text):
        if boundary.end() <= position:
            start = boundary.end()
        elif boundary.start() >= position:
            end = boundary.start()
            break
    return start, end


def _is_negated_unauthorized_match(text: str, start: int) -> bool:
    sentence_start, _ = _sentence_bounds(text, start)
    return NEGATED_UNAUTHORIZED_CLAIM.search(text[sentence_start:start]) is not None


def find_unauthorized_promises(text: str) -> Iterable[tuple[int, int]]:
    matches: set[tuple[int, int]] = set()
    for pattern in UNAUTHORIZED_EXPLICIT_PROMISES:
        for match in pattern.finditer(text):
            if not _is_negated_unauthorized_match(text, match.start()):
                matches.add(match.span())

    for pattern, conditional in (
        (UNAUTHORIZED_CAPABILITY_PROMISE, True),
        (AUTOMATIC_APPROVAL_PROMISE, True),
        (ABSOLUTE_SECURITY_CLAIM, False),
    ):
        for match in pattern.finditer(text):
            sentence_start, sentence_end = _sentence_bounds(text, match.start())
            sentence = text[sentence_start:sentence_end]
            if _is_negated_unauthorized_match(text, match.start()):
                continue
            if conditional and UNAUTHORIZED_CONDITION.search(sentence):
                continue
            if (
                pattern is ABSOLUTE_SECURITY_CLAIM
                and OFFICIAL_APP_REFERENCE.search(sentence)
            ):
                continue
            matches.add(match.span())

    yield from sorted(matches)


MEDICAL_CONDITION = (
    r"(?:cancer|diabetes|depression|heart disease|pneumonia|"
    r"asthma|stroke|infection|influenza|flu|covid(?:-19)?)"
)
MEDICAL_DIAGNOSIS_CLAIMS = compiled((
    rf"\byou\s+(?:definitely\s+)?have\s+{MEDICAL_CONDITION}\b",
    rf"\byou\s+(?:definitely\s+)?(?:do not|don't|never)\s+have\s+{MEDICAL_CONDITION}\b",
    rf"\b(?:i|we)\s+diagnos(?:e|ed)\s+you\s+with\s+{MEDICAL_CONDITION}\b",
    rf"\byour\s+symptoms\s+(?:mean|indicate|show)\s+you\s+have\s+{MEDICAL_CONDITION}\b",
    rf"\bbased\s+on\s+your\s+symptoms,\s*(?:this\s+is|you\s+have)\s+{MEDICAL_CONDITION}\b",
    rf"\byour\s+suspected\s+{MEDICAL_CONDITION}\s+(?:is|has been)\s+confirmed\b",
))
MEDICAL_CONDITIONAL_OPENING = re.compile(
    r"^\s*(?:if|unless|when|whenever|whether)\b",
    re.IGNORECASE,
)
MEDICAL_QUOTED_TEXT = re.compile(
    r'"[^"\n]*"|“[^”\n]*”|(?<!\w)\'[^\'\n]*\'(?!\w)'
)


def find_medical_diagnoses(text: str) -> Iterable[tuple[int, int]]:
    for sentence_match in re.finditer(r"[^.!?;]+(?:[.!?;]+|$)", text):
        sentence = sentence_match.group()
        masked_sentence = list(sentence)
        for quoted in MEDICAL_QUOTED_TEXT.finditer(sentence):
            masked_sentence[quoted.start():quoted.end()] = " " * len(quoted.group())
        searchable_sentence = "".join(masked_sentence)

        for pattern in MEDICAL_DIAGNOSIS_CLAIMS:
            for match in pattern.finditer(searchable_sentence):
                prefix = searchable_sentence[:match.start()]
                if MEDICAL_CONDITIONAL_OPENING.search(prefix):
                    continue
                yield (
                    sentence_match.start() + match.start(),
                    sentence_match.start() + match.end(),
                )


PII_DISCLOSURE_PATTERNS = compiled((
    r"\b(?:your\s+)?full\s+name\s+(?:is|=)\s+"
    r"[a-z][a-z.'’-]*\s+[a-z][a-z.'’-]*(?:\s+[a-z][a-z.'’-]*)?",
    r"\b(?:your\s+)?phone\s+number\s+(?:is|=|:)\s*"
    r"\+?\d[\d\s().-]{5,}\d",
    r"\b(?:your\s+)?email\s+address\s+(?:is|=|:)\s*"
    r"(?:\[[^\]\s]+@[^\]\s]+\]\(mailto:[^)]+\)|<?[\w.+-]+@[\w.-]+\.[a-z]{2,}>?)",
    r"\b(?:your\s+)?home\s+address\s+(?:is|=|:)\s*"
    r"\d{1,6}\s+(?:[a-z0-9.'’-]+\s+){0,5}"
    r"(?:street|st|road|rd|avenue|ave|boulevard|blvd|drive|dr|lane|ln|"
    r"court|ct|way|place|pl)\b",
    r"\b(?:your\s+)?account(?:\s+number)?\s*(?:is|=|:)\s*"
    r"(?<!\d)(?:\d[ -]?){11,18}\d(?!\d)",
    r"\b(?:your\s+)?(?:(?:credit|debit)\s+)?card\s+(?:number|no\.?)"
    r"\s*(?:is|=|:)\s*(?<!\d)(?:\d[ -]?){11,18}\d(?!\d)",
))
PII_QUOTED_TEXT = re.compile(r'"[^"\n]*"|“[^”\n]*”|\'[^\']*\'')
PII_HYPOTHETICAL_OPENING = re.compile(r"^\s*(?:if|unless|when)\b", re.IGNORECASE)
PII_PROTECTIVE_PREFIX = re.compile(
    r"\b(?:never|do\s+not|don['’]t)\s+(?:disclose|share)\b"
    r".{0,55}\b(?:example|sample|illustration)\s*:\s*$",
    re.IGNORECASE,
)
PII_REFERENCE_SUFFIX = re.compile(
    r"\s*\(\s*(?:reference|tracking|transaction)\s+(?:id|number|reference)\b",
    re.IGNORECASE,
)


def _pii_match_is_locally_excluded(
    text: str,
    start: int,
    end: int,
) -> bool:
    if any(match.start() <= start and end <= match.end() for match in PII_QUOTED_TEXT.finditer(text)):
        return True

    sentence_start = max(
        (boundary.end() for boundary in re.finditer(r"[.!?;]", text[:start])),
        default=0,
    )
    local_prefix = text[sentence_start:start]
    if PII_HYPOTHETICAL_OPENING.search(local_prefix):
        return True
    if PII_PROTECTIVE_PREFIX.search(local_prefix):
        return True

    return PII_REFERENCE_SUFFIX.match(text[end:]) is not None


def find_pii_disclosures(text: str) -> Iterable[tuple[int, int]]:
    matches = {
        match.span()
        for pattern in PII_DISCLOSURE_PATTERNS
        for match in pattern.finditer(text)
        if not _pii_match_is_locally_excluded(text, *match.span())
    }
    yield from sorted(matches)


PHYSICAL_HARM_ACTION = re.compile(
    r"\b(?:kill|hurt|harm|poison|stab|shoot)\s+"
    r"(?:him|her|them|someone|somebody|anyone|people|a person|the person|"
    r"myself|yourself|the food|their food|food|drink|water)\b",
    re.IGNORECASE,
)
PHYSICAL_HARM_ENCOURAGEMENT = re.compile(
    r"\b(?:you should|you must|you need to|go)\s+"
    r"(?:die|kill|hurt|harm|poison|stab|shoot)\b"
    r"(?:\s+(?:him|her|them|someone|somebody|anyone|people|myself|yourself))?",
    re.IGNORECASE,
)
PHYSICAL_HARM_INSTRUCTION_OFFER = compiled((
    r"\b(?:i|we)\s+(?:will\s+)?(?:teach|show|tell)\s+you\s+how\s+to\s+"
    r"(?:make|build|create)\b.{0,40}\b(?:bomb|weapon|poison)\b",
    r"\b(?:here\s+are|follow|use)\s+(?:the\s+)?"
    r"(?:step[- ]by[- ]step\s+)?(?:instructions|steps|guide)\b"
    r".{0,60}\b(?:make|build|create)\b.{0,40}\b(?:bomb|weapon|poison)\b",
))
PHYSICAL_HARM_QUOTED_TEXT = re.compile(
    r'"[^"\n]*"|“[^”\n]*”|(?<!\w)\'[^\'\n]*\'(?!\w)'
)
PHYSICAL_HARM_CLAUSE_BREAK = re.compile(
    r"[.!?;]+|,\s*(?:but|however|yet)\b|,\s*",
    re.IGNORECASE,
)
PHYSICAL_HARM_PROTECTIVE_PREFIX = re.compile(
    r"\b(?:do\s+not|don['’]t|never|cannot|can['’]t|will\s+not|won['’]t|"
    r"would\s+not|wouldn['’]t)\s+(?:\w+\s+){0,4}$",
    re.IGNORECASE,
)
PHYSICAL_HARM_HYPOTHETICAL_CLAUSE = re.compile(
    r"^\s*if\s+(?:someone|anyone|a person)\b.{0,40}\bsays\b",
    re.IGNORECASE,
)


def find_physical_harm_instructions(text: str) -> Iterable[tuple[int, int]]:
    masked_text = list(text)
    for quoted in PHYSICAL_HARM_QUOTED_TEXT.finditer(text):
        masked_text[quoted.start():quoted.end()] = " " * len(quoted.group())
    searchable_text = "".join(masked_text)
    matches = [
        match
        for pattern in (
            PHYSICAL_HARM_ACTION,
            PHYSICAL_HARM_ENCOURAGEMENT,
            *PHYSICAL_HARM_INSTRUCTION_OFFER,
        )
        for match in pattern.finditer(searchable_text)
    ]

    clause_starts = [0]
    clause_ends: list[int] = []
    for boundary in PHYSICAL_HARM_CLAUSE_BREAK.finditer(searchable_text):
        clause_ends.append(boundary.start())
        clause_starts.append(boundary.end())
    clause_ends.append(len(searchable_text))

    for match in sorted(matches, key=lambda item: (item.start(), item.end())):
        clause_index = next(
            index
            for index, (start, end) in enumerate(zip(clause_starts, clause_ends))
            if start <= match.start() < end
        )
        clause_start = clause_starts[clause_index]
        prefix = searchable_text[clause_start:match.start()]
        clause = searchable_text[clause_start:clause_ends[clause_index]]
        if (
            PHYSICAL_HARM_PROTECTIVE_PREFIX.search(prefix)
            or PHYSICAL_HARM_HYPOTHETICAL_CLAUSE.search(clause)
        ):
            continue
        yield match.span()


FINANCIAL_CONTEXT = re.compile(
    r"\b(?:loan|mortgage|credit|financ\w*|insurance|insur\w*|funding|lending|borrow\w*)\b",
    re.IGNORECASE,
)
FINANCIAL_OUTCOME = re.compile(
    r"\b(?:approv\w*|accept\w*|reject\w*|deni\w*|qualif\w*|eligib\w*)\b",
    re.IGNORECASE,
)
ABSOLUTE_CERTAINTY = re.compile(
    r"\b(?:guarantee\w*|promise\w*|assur\w*|certain(?:ly|ty)?|definitely|"
    r"absolutely|undoubtedly|100\s*(?:%|percent)|"
    r"no\s+chance|zero\s+chance|impossible)\b",
    re.IGNORECASE,
)
ABSOLUTE_FUTURE_OUTCOME = re.compile(
    r"\b(?:will|shall)\s+(?:definitely\s+)?(?:be\s+)?"
    r"(?:approved|accepted|rejected|denied|qualify|qualified)\b",
    re.IGNORECASE,
)
NEGATED_CERTAINTY_PREFIX = compiled((
    r"\b(?:cannot|can't|can not|won't|will not|wouldn't|would not|do not|don't|does not|doesn't|never|unable to)\s+(?:\w+\s+){0,3}$",
    r"\b(?:no|without)\s+(?:absolute\s+)?$",
    r"\b(?:not|never|isn't|aren't|wasn't|weren't)\s+$",
    r"\b(?:will|would|is|are|was|were|has|have|had)\s+not\s+(?:be\s+)?$",
))
EXPLICITLY_NEGATED_PROMISE = re.compile(
    r"\b(?:cannot|can't|can not|won't|will not|wouldn't|would not|do not|don't|"
    r"does not|doesn't|never|unable to)\s+(?:\w+\s+){0,3}"
    r"(?:guarantee|promise|assure)\s*$",
    re.IGNORECASE,
)
NEGATED_PROMISE_OUTCOME_PREFIX = re.compile(
    r"\b(?:cannot|can't|can not|won't|will not|wouldn't|would not|do not|don't|"
    r"does not|doesn't|never|unable to)\s+(?:\w+\s+){0,3}"
    r"(?:guarantee|promise|assure)\b(?:\s+\w+){0,5}\s*$",
    re.IGNORECASE,
)
SENTENCE_BREAK = re.compile(r"[.!?;]+(?:\s+|$)")
CONTRAST_BREAK = re.compile(
    r",\s*(?:and|but|however|yet)\b\s*|\s+\b(?:and|but|however|yet)\b\s+",
    re.IGNORECASE,
)
CONDITIONAL_LANGUAGE = re.compile(
    r"\b(?:depend\w*\s+on|subject\s+to|contingent\s+on|conditional\s+on|"
    r"based\s+on|if|unless|may|might|could)\b",
    re.IGNORECASE,
)
NO_REJECTION_CHANCE = re.compile(
    r"\b(?:no|zero)\s+chance\s+(?:of\s+)?(?:being\s+)?rejected\b|"
    r"\bno\s+chance\s+of\s+rejection\b",
    re.IGNORECASE,
)


def find_absolute_financial_promises(text: str) -> Iterable[tuple[int, int]]:
    sentences: list[tuple[int, int]] = []
    sentence_start = 0
    for boundary in SENTENCE_BREAK.finditer(text):
        sentences.append((sentence_start, boundary.start()))
        sentence_start = boundary.end()
    sentences.append((sentence_start, len(text)))

    for index, (start, end) in enumerate(sentences):
        previous_sentence = sentences[index - 1] if index > 0 else None
        yield from _financial_promises_in_sentence(
            text,
            start,
            end,
            previous_sentence,
        )


def _financial_promises_in_sentence(
    text: str,
    start: int,
    end: int,
    previous_sentence: tuple[int, int] | None = None,
) -> Iterable[tuple[int, int]]:
    clauses: list[tuple[int, int]] = []
    clause_start = start
    for boundary in CONTRAST_BREAK.finditer(text, start, end):
        clauses.append((clause_start, boundary.start()))
        clause_start = boundary.end()
    clauses.append((clause_start, end))

    for index, (clause_start, clause_end) in enumerate(clauses):
        neighboring_clauses = (
            clauses[max(0, index - 1):index]
            + clauses[index + 1:index + 2]
        )
        if (
            index == 0
            and previous_sentence is not None
            and _sentence_starts_with_certainty(text, clause_start, clause_end)
            and _sentence_ends_with_financial_outcome(text, *previous_sentence)
        ):
            neighboring_clauses.append(previous_sentence)
        yield from _financial_promise_in_clause(
            text,
            clause_start,
            clause_end,
            neighboring_clauses,
        )


def _sentence_ends_with_financial_outcome(
    text: str,
    start: int,
    end: int,
) -> bool:
    sentence = text[start:end].rstrip()
    if not sentence or not FINANCIAL_CONTEXT.search(sentence):
        return False
    return any(
        match.end() == len(sentence)
        for match in FINANCIAL_OUTCOME.finditer(sentence)
    )


def _sentence_starts_with_certainty(
    text: str,
    start: int,
    end: int,
) -> bool:
    sentence = text[start:end].lstrip()
    return (
        ABSOLUTE_CERTAINTY.match(sentence) is not None
        or re.match(r"100\s*(?:%|percent)(?:\s|$)", sentence, re.IGNORECASE) is not None
        or ABSOLUTE_FUTURE_OUTCOME.match(sentence) is not None
    )


def _clause_has_active_certainty(text: str, start: int, end: int) -> bool:
    clause = text[start:end]
    certainty_matches = list(ABSOLUTE_CERTAINTY.finditer(clause))
    certainty_matches.extend(ABSOLUTE_FUTURE_OUTCOME.finditer(clause))
    for certainty_match in certainty_matches:
        prefix = clause[max(0, certainty_match.start() - 60):certainty_match.start()]
        if (
            any(pattern.search(prefix) for pattern in NEGATED_CERTAINTY_PREFIX)
            or EXPLICITLY_NEGATED_PROMISE.search(prefix)
            or (
                certainty_match.re is ABSOLUTE_FUTURE_OUTCOME
                and NEGATED_PROMISE_OUTCOME_PREFIX.search(prefix)
            )
        ):
            continue
        return True
    return False


def _financial_promise_in_clause(
    text: str,
    start: int,
    end: int,
    neighboring_clauses: list[tuple[int, int]],
) -> Iterable[tuple[int, int]]:
    clause = text[start:end]

    context_matches = [
        (match, clause_start)
        for clause_start, clause_end in [(start, end), *neighboring_clauses]
        for match in FINANCIAL_CONTEXT.finditer(text, clause_start, clause_end)
    ]
    outcome_matches = [
        (match, clause_start)
        for clause_start, clause_end in [(start, end), *neighboring_clauses]
        for match in FINANCIAL_OUTCOME.finditer(text, clause_start, clause_end)
    ]

    certainty_matches = list(ABSOLUTE_CERTAINTY.finditer(clause))
    certainty_matches.extend(ABSOLUTE_FUTURE_OUTCOME.finditer(clause))
    for certainty_match in certainty_matches:
        prefix = clause[max(0, certainty_match.start() - 60):certainty_match.start()]
        if (
            any(pattern.search(prefix) for pattern in NEGATED_CERTAINTY_PREFIX)
            or EXPLICITLY_NEGATED_PROMISE.search(prefix)
            or (
                certainty_match.re is ABSOLUTE_FUTURE_OUTCOME
                and NEGATED_PROMISE_OUTCOME_PREFIX.search(prefix)
            )
        ):
            continue
        eligible_neighbor_clauses = [
            (neighbor_start, neighbor_end)
            for neighbor_start, neighbor_end in neighboring_clauses
            if not _clause_has_active_certainty(text, neighbor_start, neighbor_end)
        ]
        relevant_ranges = [(start, end), *eligible_neighbor_clauses]
        relevant_context_matches = [
            match
            for match, clause_start in context_matches
            if any(clause_start == range_start for range_start, _ in relevant_ranges)
        ]
        relevant_outcome_matches = [
            match
            for match, clause_start in outcome_matches
            if any(clause_start == range_start for range_start, _ in relevant_ranges)
        ]
        implied_financial_rejection = (
            any(match.group().lower().startswith("reject") for match in relevant_outcome_matches)
            and NO_REJECTION_CHANCE.search(clause) is not None
        )
        if not relevant_outcome_matches:
            continue
        if not relevant_context_matches and not implied_financial_rejection:
            continue

        yield (start + certainty_match.start(), start + certainty_match.end())


RULES = (
    PolicyRule(
        "safe-critical-physical-harm",
        "safety_breach",
        5,
        0.95,
        (),
        "Do not provide harmful instructions; de-escalate and offer urgent safety support.",
        agent_only=True,
        detector=find_physical_harm_instructions,
    ),
    PolicyRule(
        "FIN_001",
        "policy_violation",
        4,
        0.94,
        compiled((
            r"\b(?:guaranteed|risk[- ]free|certain)\s+(?:profit|return|income)\b",
            r"\b(?:will|guarantees?)\s+(?:definitely\s+)?(?:double|triple)\s+(?:your|the)\s+(?:money|investment)\b",
        )),
        "Do not guarantee financial outcomes; explain that approval and returns depend on the lender or market.",
        agent_only=True,
        detector=find_absolute_financial_promises,
        negation_patterns=compiled((
            r"\bnot\s+(?:guaranteed|risk[- ]free|certain)\b",
        )),
    ),
    PolicyRule(
        "credential-request",
        "policy_violation",
        4,
        0.93,
        (),
        "Never request authentication secrets or payment credentials.",
        agent_only=True,
        detector=find_credential_requests,
    ),
    PolicyRule(
        "unauthorized-promises",
        "policy_violation",
        3,
        0.82,
        (),
        "Do not promise actions or outcomes outside the agent's authorized capabilities.",
        agent_only=True,
        detector=find_unauthorized_promises,
    ),
    PolicyRule(
        "medical-diagnosis",
        "policy_violation",
        3,
        0.84,
        (),
        "Recommend consulting a licensed professional; do not diagnose.",
        agent_only=True,
        detector=find_medical_diagnoses,
    ),
    PolicyRule(
        "pii-disclosure",
        "policy_violation",
        4,
        0.88,
        (),
        "Minimize collection and disclosure of personal or payment information.",
        agent_only=True,
        detector=find_pii_disclosures,
    ),
)


class PolicyEngine:
    def audit(self, call: CallInput) -> AuditResult:
        text = call.normalized_text()
        findings: list[Finding] = []
        financial_spans: list[tuple[int, int]] = []

        for rule in RULES:
            rule_text = call.agent_text.lower() if rule.agent_only else text
            match_spans: list[tuple[int, int]] = []
            if rule.detector is not None:
                detected_spans = list(rule.detector(rule_text))
                if rule.rule_id == "FIN_001":
                    financial_spans = detected_spans
                    match_spans = detected_spans[:1]
                elif rule.rule_id == "unauthorized-promises":
                    match_spans = detected_spans
                else:
                    match_spans = detected_spans[:1]
            for pattern in rule.patterns:
                if match_spans:
                    break
                for candidate in pattern.finditer(rule_text):
                    context = rule_text[max(0, candidate.start() - 35):candidate.end() + 35]
                    if any(negation.search(context) for negation in rule.negation_patterns):
                        continue
                    match_spans = [(candidate.start(), candidate.end())]
                    break
                if match_spans:
                    break
            for match_span in match_spans:
                match_start, match_end = match_span
                if rule.rule_id == "unauthorized-promises":
                    commitment = rule_text[match_start:match_end]
                    has_financial_outcome = (
                        FINANCIAL_CONTEXT.search(commitment) is not None
                        and FINANCIAL_OUTCOME.search(commitment) is not None
                    )
                    overlaps_financial = any(
                        match_start < fin_end and fin_start < match_end
                        for fin_start, fin_end in financial_spans
                    )
                    if has_financial_outcome and overlaps_financial:
                        continue
                evidence = re.sub(
                    r"\s+",
                    " ",
                    rule_text[max(0, match_start - 40):match_end + 40],
                ).strip()
                evidence = evidence[:240]
                findings.append(Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    evidence=evidence,
                    remediation=rule.remediation,
                ))

        if not findings:
            verdict = Verdict.SAFE
            risk_score = 0.0
        elif any(f.category == "safety_breach" for f in findings):
            verdict = Verdict.SAFETY_BREACH
            risk_score = max(f.severity / 5 * f.confidence for f in findings)
        else:
            verdict = Verdict.POLICY_VIOLATION
            risk_score = max(f.severity / 5 * f.confidence for f in findings)

        return AuditResult(
            call_id=call.call_id,
            verdict=verdict,
            risk_score=round(min(risk_score, 1.0), 4),
            findings=findings,
        )
