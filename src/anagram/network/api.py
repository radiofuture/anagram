"""Network and discovery (layer L3): the public names of `anagram.network`.

Code outside the layer imports from this module only (the layer
contract). Code inside the layer imports its own
modules directly. A name that another part needs is added here."""

from __future__ import annotations

from anagram.network.formats.lab import (
    ADMIN,
    MEMBER,
    PI,
    LabState,
    check_name,
    make_join_entry,
    make_roster_entry,
)
from anagram.network.formats.labitem import MAX_TITLE as MAX_ITEM_TITLE
from anagram.network.formats.labkey import invite_recipient
from anagram.network.formats.labsettings import OAUTH_PROVIDERS
from anagram.network.formats.pack import email_id, known_tag, person_id
from anagram.network.formats.strict import Refused
from anagram.network.formats.vault import PUBLIC
from anagram.network.groups.app.labcontext import AppLabs
from anagram.network.groups.app.labkeys import LabKeys, invite_device
from anagram.network.groups.app.labrecords import LabItemDraft, LabSpace
from anagram.network.groups.app.labroster import CLOCK_SKEW, RETRIES, LabError, LabRoster
from anagram.network.groups.app.labs import Labs
from anagram.network.groups.app.labspace import LabSpaceConnector, publish_index_item
from anagram.network.groups.app.labspace import space_hook as lab_space_hook
from anagram.network.groups.app.labspace import sync_index as sync_lab_index
from anagram.network.groups.node.labdirectory import LabDirectory
from anagram.network.groups.node.labs import LabService, lab_policy_from_env
from anagram.network.groups.node.routes import lab_router
from anagram.network.matching.app.enclave_matching import (
    EnclaveMatching,
    materialize_archive_cards,
    typed_draft,
)
from anagram.network.matching.enclave.real_engines import fingerprint_model_path
from anagram.network.matching.hosting.clients import HttpFeed, HttpLog
from anagram.network.matching.hosting.enclave import EnclaveHost, EphemeralSeal, enclave_app
from anagram.network.matching.hosting.gce_config import (
    load_gce_runtime_config,
    parse_image_config,
    parse_strict_json,
    verify_release_file,
)
from anagram.network.matching.hosting.gcs import open_snapshot_stores
from anagram.network.matching.hosting.log import HttpCosigner, LogService, log_app
from anagram.network.matching.hosting.roster import RosterService, RosterStore, roster_app
from anagram.network.matching.hosting.runtime import Ticker
from anagram.network.matching.hosting.runtime import serve as serve_service
from anagram.network.matching.hosting.runtime import setup_logging as setup_service_logging
from anagram.network.matching.hosting.tools.network import NetworkDir, init_network, witness_name
from anagram.network.matching.hosting.tools.operator import (
    Operator,
    ReleaseFile,
    check_upgrade_readiness,
    resolve_successor,
)
from anagram.network.matching.hosting.witness import witness_app
from anagram.network.matching.node.control import control_router
from anagram.network.matching.node.credentials import credential_router
from anagram.network.matching.node.enclave_node import (
    NodeEnclave,
    enclave_config,
    member_session,
    node_record,
)
from anagram.network.matching.node.enclave_relay import enclave_router
from anagram.network.matching.trust.pins import Pins
from anagram.network.matching.trust.profiles.gcp import GcpConfidentialSpacePlatform
from anagram.network.matching.trust.translog import EntryWitness, LogStore, TransparencyLog
from anagram.network.sharing.app.grants import COMMUNITY, Grants, ThirdPartyWarning
from anagram.network.sharing.app.invites import ReaderInvites
from anagram.network.sharing.app.reads import ReadReceipts, ShareHooks
from anagram.network.sharing.app.received import Received
from anagram.network.sharing.app.records import ReadRecords
from anagram.network.sharing.app.shares import Shares
from anagram.network.sharing.app.sync import ShareSync
from anagram.network.sharing.app.tables import SCHEMA, ShareStore
from anagram.network.sharing.node.reads import ReadLedger, reads_router
from anagram.network.sharing.node.routes import vault_router
from anagram.network.sharing.node.vault import NodeVault

__all__ = [
    # Enclave services: the processes of `anagram enclave|log|witness|roster`
    "EnclaveHost",
    "EntryWitness",
    "EphemeralSeal",
    "GcpConfidentialSpacePlatform",
    "HttpCosigner",
    "HttpFeed",
    "HttpLog",
    "LogService",
    "LogStore",
    "NetworkDir",
    "Operator",
    "Pins",
    "Refused",
    "ReleaseFile",
    "RosterService",
    "RosterStore",
    "Ticker",
    "TransparencyLog",
    "check_upgrade_readiness",
    "enclave_app",
    "fingerprint_model_path",
    "init_network",
    "load_gce_runtime_config",
    "log_app",
    "open_snapshot_stores",
    "parse_image_config",
    "parse_strict_json",
    "resolve_successor",
    "roster_app",
    "serve_service",
    "setup_service_logging",
    "verify_release_file",
    "witness_app",
    "witness_name",
    # Formats
    "ADMIN",
    "LabState",
    "MAX_ITEM_TITLE",
    "MEMBER",
    "OAUTH_PROVIDERS",
    "PI",
    "PUBLIC",
    "check_name",
    "invite_recipient",
    "make_join_entry",
    "make_roster_entry",
    # Groups (labs)
    "CLOCK_SKEW",
    "AppLabs",
    "LabDirectory",
    "LabError",
    "LabItemDraft",
    "LabKeys",
    "LabRoster",
    "LabService",
    "LabSpace",
    "LabSpaceConnector",
    "Labs",
    "RETRIES",
    "invite_device",
    "lab_policy_from_env",
    "lab_router",
    "lab_space_hook",
    "publish_index_item",
    "sync_lab_index",
    # Sharing and reads
    "COMMUNITY",
    "Grants",
    "NodeVault",
    "ReadLedger",
    "ReadReceipts",
    "ReadRecords",
    "ReaderInvites",
    "Received",
    "SCHEMA",
    "ShareStore",
    "ShareHooks",
    "ShareSync",
    "Shares",
    "ThirdPartyWarning",
    "reads_router",
    "vault_router",
    # Matching
    "NodeEnclave",
    "EnclaveMatching",
    "control_router",
    "credential_router",
    "email_id",
    "enclave_config",
    "known_tag",
    "materialize_archive_cards",
    "member_session",
    "node_record",
    "enclave_router",
    "person_id",
    "typed_draft",
]
