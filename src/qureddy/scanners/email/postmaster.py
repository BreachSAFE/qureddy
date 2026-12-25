# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Translate a saved Google Postmaster v2 query and its pages into scoped rates.

Only the four DAILY rate families are supported. Discard opaque IDs, pagination
tokens and parent-domain rows before constructing any exportable observation.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt
from pydantic.alias_generators import to_camel

from qureddy.core.email import DailyRate, PostmasterReport, RateDefinition, RateQuery
from qureddy.core.email_policy import Label  # noqa: TC001 -- Pydantic runtime schema

_MAX_DAYS = 366


class _Wire(BaseModel):
    """Read the provider's field names directly without exposing raw messages."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, alias_generator=to_camel)


class _Date(_Wire):
    year: StrictInt = Field(ge=1, le=9999)
    month: StrictInt = Field(ge=1, le=12)
    day: StrictInt = Field(ge=1, le=31)

    def value(self) -> date:
        return date(self.year, self.month, self.day)


class _Range(_Wire):
    start: _Date
    end: _Date


class _TimeQuery(_Wire):
    date_list: dict[Literal["dates"], list[_Date]] | None = None
    date_ranges: dict[Literal["dateRanges"], list[_Range]] | None = None

    def days(self) -> tuple[date, ...]:
        if (self.date_list is None) == (self.date_ranges is None):
            raise ValueError("expected either a date list or date ranges")
        days = [d.value() for d in (self.date_list or {}).get("dates", [])]
        for period in (self.date_ranges or {}).get("dateRanges", []):
            start = period.start.value()
            count = (period.end.value() - start).days + 1
            if count < 1 or len(days) + count > _MAX_DAYS:
                raise ValueError("invalid or excessive date range")
            days.extend(start + timedelta(days=i) for i in range(count))
        return tuple(sorted(days))


class _Metric(_Wire):
    name: Label
    base_metric: dict[Literal["standardMetric"], str]
    filter: str = ""


class _Request(_Wire):
    parent: str
    aggregation_granularity: Literal["DAILY", "AGGREGATION_GRANULARITY_UNSPECIFIED"] = "DAILY"
    metric_definitions: list[_Metric] = Field(min_length=1, max_length=100)
    time_query: _TimeQuery
    page_size: StrictInt | None = Field(default=None, ge=0, le=200)

    def query(self, domain: str) -> RateQuery:
        if self.parent.lower() != f"domains/{domain}":
            raise ValueError("Postmaster request domain mismatch")
        metrics = {
            m.name: RateDefinition.model_validate(
                {"kind": m.base_metric.get("standardMetric"), "filter": m.filter}
            )
            for m in self.metric_definitions
        }
        if len(metrics) != len(self.metric_definitions):
            raise ValueError("ambiguous metric name")
        return RateQuery(dates=self.time_query.days(), metrics=metrics)


class _Stat(_Wire):
    name: str | None = None
    metric: Label
    date: _Date
    value: Annotated[
        dict[Literal["doubleValue", "floatValue"], StrictFloat], Field(min_length=1, max_length=1)
    ]

    def measurement(self, domain: str, query: RateQuery) -> DailyRate:
        if self.name and not self.name.lower().startswith(f"domains/{domain}/domainstats/"):
            raise ValueError("Postmaster statistic domain mismatch")
        definition = query.metrics.get(self.metric)
        if definition is None:
            raise ValueError("unrequested metric")
        return DailyRate(
            day=self.date.value(),
            rate=next(iter(self.value.values())),
            kind=definition.kind,
            filter=definition.filter,
        )


class _Page(_Wire):
    domain_stats: tuple[_Stat, ...] = Field(default=(), max_length=200)
    next_page_token: str = Field(default="", repr=False, exclude=True, max_length=8192)


class _Row(_Wire):
    requirement: Label
    status: dict[Literal["status"], Literal["COMPLIANT", "NEEDS_WORK", "STATE_UNSPECIFIED"]]


class _ComplianceData(_Wire):
    domain_id: Label
    row_data: tuple[_Row, ...] = ()
    # Only requirement rows enter the normalized report.
    deliverability_status_verdict: dict[str, object] | None = None
    one_click_unsubscribe_verdict: dict[str, object] | None = None
    honor_unsubscribe_verdict: dict[str, object] | None = None

    def require_domain(self, domain: str) -> None:
        if self.domain_id.lower() != domain:
            raise ValueError("Postmaster subdomain mismatch")

    def statuses(self) -> dict[str, str]:
        statuses: dict[str, str] = {
            r.requirement: r.status.get("status", "STATE_UNSPECIFIED") for r in self.row_data
        }
        if len(statuses) != len(self.row_data):
            raise ValueError("duplicate compliance requirement")
        return statuses


class _Compliance(_Wire):
    name: str
    compliance_data: _ComplianceData | None = None
    subdomain_compliance_data: _ComplianceData | None = None

    def exact_rows(self, domain: str) -> tuple[dict[str, str] | None, str | None]:
        if self.name.lower() != f"domains/{domain}/compliancestatus":
            raise ValueError("Postmaster compliance domain mismatch")
        parent, child = self.compliance_data, self.subdomain_compliance_data
        if child:
            child.require_domain(domain)
        if parent and parent.domain_id.lower() != domain:
            if not domain.endswith("." + parent.domain_id.lower()):
                raise ValueError("unrelated Postmaster parent")
            if child is None:
                return None, parent.domain_id
        selected = child or parent
        return selected.statuses() if selected else {}, None


class PostmasterExport(_Wire):
    """One sanitized export. No live provider access or credentials."""

    domain: Label
    request: _Request | None = None
    pages: tuple[_Page, ...] | None = Field(default=None, min_length=1, max_length=512)
    compliance: _Compliance | None = None
    daily_error: StrictInt | None = Field(default=None, alias="daily_error")
    compliance_error: StrictInt | None = Field(default=None, alias="compliance_error")

    def normalize(self) -> PostmasterReport:
        """Keep only records for this domain and the requested metric definitions."""
        domain = self.domain.lower()
        data: dict[str, object] = {
            "domain": domain,
            "daily_error": self.daily_error,
            "compliance_error": self.compliance_error,
        }
        if self.compliance:
            data["compliance"], data["parent_only"] = self.compliance.exact_rows(domain)
        if self.pages and not self.request:
            raise ValueError("missing Postmaster request")
        if self.request:
            query = self.request.query(domain)
            data["query"] = query
            if self.pages:
                data["daily"] = self._measurements(domain, query)
                data["partial"] = bool(self.pages[-1].next_page_token or self.daily_error)
            elif not self.daily_error:
                raise ValueError("missing response pages")
        return PostmasterReport.model_validate(data)

    def _measurements(self, domain: str, query: RateQuery) -> list[DailyRate]:
        """A final continuation token means more data exists outside the export."""
        seen: set[str] = set()
        rates: list[DailyRate] = []
        pages = self.pages or ()
        for index, page in enumerate(pages):
            if index and not pages[index - 1].next_page_token:
                raise ValueError("unexpected page after the final response")
            if token := page.next_page_token:
                if token in seen:
                    raise ValueError("repeated Postmaster page")
                seen.add(token)
            rates.extend(stat.measurement(domain, query) for stat in page.domain_stats)
        return rates
