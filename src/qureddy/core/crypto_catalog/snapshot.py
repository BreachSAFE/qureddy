# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Compiled indexes → exact identity → shared NIST record → scoped usage rules."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.evaluation import UsageDecision, evaluate_usage
from qureddy.core.crypto_catalog.models import (
    AlgorithmSpec,
    CatalogReceipt,
    Classification,
    ComponentRole,
    MatchStatus,
    NistPublication,
    Protocol,
    ProtocolEntry,
    VendorId,
)

if TYPE_CHECKING:
    from datetime import date

    from qureddy.core.crypto_catalog.guidance import NistRecord, NistStatus

AlgorithmIdentity = tuple[str, str]
ProtocolIdentity = tuple[Protocol, str, str]
ProtocolNamespace = tuple[Protocol, str]


@dataclass(frozen=True, slots=True, init=False)
class CryptoCatalogSnapshot:
    """Immutable indexes and receipt used by protocol classifiers."""

    publications: Mapping[str, NistPublication]
    _nist_records: Mapping[str, NistRecord]
    _algorithms_by_id: Mapping[str, AlgorithmSpec]
    _algorithm_identifiers: Mapping[AlgorithmIdentity, AlgorithmSpec]
    _algorithm_case_policy: Mapping[str, bool]
    _protocol_entries_by_id: Mapping[str, ProtocolEntry]
    _protocol_identifiers: Mapping[ProtocolIdentity, ProtocolEntry]
    _protocol_case_policy: Mapping[ProtocolNamespace, bool]
    _components: Mapping[str, tuple[tuple[ComponentRole, AlgorithmSpec], ...]]
    _vendor_ids: tuple[VendorId, ...]
    receipt: CatalogReceipt

    def __init__(
        self,
        *,
        publications: Mapping[str, NistPublication],
        nist_records: Mapping[str, NistRecord],
        algorithms_by_id: Mapping[str, AlgorithmSpec],
        algorithm_identifiers: Mapping[AlgorithmIdentity, AlgorithmSpec],
        algorithm_case_policy: Mapping[str, bool],
        protocol_entries_by_id: Mapping[str, ProtocolEntry],
        protocol_identifiers: Mapping[ProtocolIdentity, ProtocolEntry],
        protocol_case_policy: Mapping[ProtocolNamespace, bool],
        vendor_ids: tuple[VendorId, ...] = (),
        receipt: CatalogReceipt,
    ) -> None:
        """Freeze defensive copies of all compiled indexes and the receipt."""
        object.__setattr__(self, "publications", MappingProxyType(dict(publications)))
        object.__setattr__(self, "_nist_records", MappingProxyType(dict(nist_records)))
        object.__setattr__(self, "_algorithms_by_id", MappingProxyType(dict(algorithms_by_id)))
        object.__setattr__(
            self,
            "_algorithm_identifiers",
            MappingProxyType(dict(algorithm_identifiers)),
        )
        object.__setattr__(
            self,
            "_algorithm_case_policy",
            MappingProxyType(dict(algorithm_case_policy)),
        )
        object.__setattr__(
            self,
            "_protocol_entries_by_id",
            MappingProxyType(dict(protocol_entries_by_id)),
        )
        object.__setattr__(
            self,
            "_protocol_identifiers",
            MappingProxyType(dict(protocol_identifiers)),
        )
        object.__setattr__(
            self,
            "_protocol_case_policy",
            MappingProxyType(dict(protocol_case_policy)),
        )
        object.__setattr__(self, "_components", MappingProxyType(self._resolved_components()))
        object.__setattr__(self, "_vendor_ids", tuple(vendor_ids))
        object.__setattr__(self, "receipt", receipt)

    def _resolved_components(self) -> dict[str, tuple[tuple[ComponentRole, AlgorithmSpec], ...]]:
        """Join each protocol entry to the algorithms its roles name."""
        return {
            key: tuple(
                (use.role, self._algorithms_by_id[use.algorithm_id]) for use in entry.algorithms
            )
            for key, entry in self._protocol_entries_by_id.items()
        }

    @property
    def algorithms_by_id(self) -> Mapping[str, AlgorithmSpec]:
        """Return the immutable canonical algorithm index."""
        return self._algorithms_by_id

    @property
    def protocol_entries_by_id(self) -> Mapping[str, ProtocolEntry]:
        """Return the immutable canonical protocol-entry index."""
        return self._protocol_entries_by_id

    def nist_for(self, algorithm: AlgorithmSpec) -> NistRecord | None:
        """Return the family record for an identity owned by this snapshot."""
        if self._algorithms_by_id.get(algorithm.id) is not algorithm:
            raise ValueError("Algorithm belongs to a different catalog snapshot")
        ref = algorithm.nist_ref
        return self._nist_records[ref.record_id] if ref else None

    def guidance_for(self, algorithm: AlgorithmSpec, use: str) -> tuple[NistStatus, ...]:
        """Return only rules for the selected parameters and requested operation."""
        record = self.nist_for(algorithm)
        ref = algorithm.nist_ref
        if record is None or ref is None:
            return ()
        return tuple(record.status[i] for i in ref.status_indices if use in record.status[i].uses)

    def evaluate(
        self,
        algorithm: AlgorithmSpec,
        use: str,
        *,
        as_of: date,
        parameters: Mapping[str, str | int] | None = None,
    ) -> UsageDecision:
        """Resolve one use against the rules pinned to this snapshot."""
        record = self.nist_for(algorithm)
        if record is None or algorithm.nist_ref is None:
            return UsageDecision("unmapped")
        return evaluate_usage(record, algorithm.nist_ref, use, as_of, parameters or {})

    def resolve_vendor_id(self, observed: str) -> VendorId | None:
        """Name an IKE Vendor ID payload body. A payload may append bytes to the value."""
        body = observed.lower()
        return next((row for row in self._vendor_ids if body.startswith(row.value)), None)

    def resolve_algorithm(self, namespace: str, value: str) -> AlgorithmSpec | None:
        """Resolve an algorithm alias under its declared case policy."""
        policy = self._algorithm_case_policy.get(namespace)
        normalized = value if policy is not False else value.casefold()
        return self._algorithm_identifiers.get((namespace, normalized))

    def resolve_components(
        self, protocol: Protocol, namespace: str, value: str
    ) -> tuple[tuple[ComponentRole, AlgorithmSpec], ...]:
        """Return each role with the shared algorithm object for an exact protocol match."""
        entry = self.resolve_entry(protocol, namespace, value)
        return self._components[entry.id] if entry is not None else ()

    def resolve_entry(self, protocol: Protocol, namespace: str, value: str) -> ProtocolEntry | None:
        """Return the registered entry under the namespace's exact case policy."""
        policy = self._protocol_case_policy.get((protocol, namespace))
        normalized = value if policy is not False else value.casefold()
        return self._protocol_identifiers.get((protocol, namespace, normalized))

    def classify(self, protocol: Protocol, namespace: str, value: str) -> Classification:
        """Resolve one exact protocol identifier without fabricating family facts."""
        entry = self.resolve_entry(protocol, namespace, value)
        if entry is None:
            return Classification(
                match_status=MatchStatus.UNKNOWN,
                protocol=protocol,
                namespace=namespace,
                raw_identifier=value,
                receipt=self.receipt,
            )
        algorithms = tuple(use.algorithm_id for use in entry.algorithms)
        ratings = (
            tuple(
                rating
                for algorithm_id in algorithms
                for rating in self._algorithms_by_id[algorithm_id].ratings
            )
            + entry.ratings
        )
        return Classification(
            match_status=MatchStatus.EXACT,
            protocol=protocol,
            namespace=namespace,
            raw_identifier=value,
            protocol_entry_id=entry.id,
            algorithm_ids=algorithms,
            ratings=ratings,
            receipt=self.receipt,
        )
