# https://cwe.mitre.org/data/downloads.html

import asyncio
import csv
import io
import json
import logging
import os
import re
import xml.etree.ElementTree as ET
from math import log
from pathlib import Path
from typing import no_type_check
from zipfile import ZipFile

import aiofiles
import httpx
import numpy as np
from pydantic_ai import RunContext, Tool
from pydantic_ai.toolsets import FunctionToolset

from aegis_ai import get_settings
from aegis_ai.data_models import CWEID, cweid_validator
from aegis_ai.toolsets.tools import default_tool_http_headers
from aegis_ai.toolsets.tools.cwe.data_models import CWE, CWESearchInput, CWEToolInput

logger = logging.getLogger(__name__)

CWE_URLS = [
    "https://cwe.mitre.org/data/csv/699.csv.zip",  # development - the only view supported by OSIM auto-completions
    # "https://cwe.mitre.org/data/csv/1000.csv.zip",  # research
    # "https://cwe.mitre.org/data/csv/1008.csv.zip",  # architectural
    # "https://cwe.mitre.org/data/csv/1081.csv.zip",  # entries with maintenance notes
]

CWE_XML_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

CACHE_DIR = Path(get_settings().config_dir) / "mitre_cwe"
CWE_DEFS_FILE = CACHE_DIR / "cwe_full_defs.json"
CWE_TFIDF_MATRIX_FILE = CACHE_DIR / "cwe_tfidf.npy"
CWE_VOCAB_FILE = CACHE_DIR / "cwe_vocab.json"
CWE_INDEX_MAP_FILE = CACHE_DIR / "cwe_index_map.json"

BUNDLED_DEFS_FILE = Path(__file__).resolve().parent / "data" / "cwe_full_defs.json"

# Cosine similarity threshold for TF-IDF retrieval
SIMILARITY_THRESHOLD = 0.12

# Heuristic boosts for common CWE patterns to improve ranking.
# Each entry: (regex, cwe_id, boost_value, optional_hint).
# When a hint is set, it is appended to the CWE's notes in search results.
# fmt: off
KEYWORD_BOOSTS: list[tuple[re.Pattern[str], str, float, str | None]] = [
    (re.compile(r"\buse[- ]?after[- ]?free\b"), "CWE-825", 0.25, None),
    (re.compile(r"\bnull (pointer|deref\w*)\b"), "CWE-476", 0.2, None),
    (re.compile(r"\bheap buffer overflow\b|\bout[- ]of[- ]bounds write\b|\boob write\b"), "CWE-787", 0.25, None),
    (re.compile(r"\bout[- ]of[- ]bounds read\b|\boob read\b"), "CWE-125", 0.2, None),
    (re.compile(r"\binteger (overflow|wrap|underflow)\b"), "CWE-190", 0.25, None),
    (re.compile(r"\bdenial[- ]of[- ]service\b|\bDoS\b|\bresource exhaustion\b|\bunbounded\b|\bno (limits|throttling)\b"), "CWE-770", 0.25, None),
    (re.compile(r"\b(regex|regular expression|catastrophic backtracking|exponential)\b"), "CWE-1333", 0.2, None),
    (re.compile(r"\bsession fixation\b"), "CWE-613", 0.25, None),
    (re.compile(r"\bcommand injection\b"), "CWE-78", 0.25, None),
    (re.compile(r"\bpath traversal\b"), "CWE-22", 0.2, None),
    (re.compile(r"\bdouble free\b"), "CWE-415", 0.25, None),
    (re.compile(r"\brace (condition)?\b"), "CWE-366", 0.2, None),
    # CWE-825: Expired/Dangling Pointer Dereference (also covers use-after-free)
    # Require a memory-related context word to avoid false positives like "expired certificate".
    (re.compile(r"(?=.*\b(dangling|stale|expired)\b)(?=.*\b(pointer|reference|memory|context|page|mmu|cache|buffer|state|resource|data|heap|stack)\b)"), "CWE-825", 0.5,
     "Keyword match: 'stale/dangling/expired' — this CWE covers accessing memory, pointers, or contexts that were previously valid but have since been freed or invalidated (use-after-free)."),
    (re.compile(r"\b(assert\w*|abort)\b.*\b(fail|reach|trigger|hit)\b|\breachable assert"), "CWE-617", 0.2, None),
    # CWE-459: Incomplete Cleanup (temp files, leftover artifacts)
    (re.compile(r"\b(incomplete|missing) cleanup\b|\bnot (deleted|removed)\b|\btemporary file\b|\bleft in (/tmp|tmp|temp)\b"), "CWE-459", 0.25, None),
    # CWE-772: Missing Release of Resource after Effective Lifetime (resource leak)
    (re.compile(r"\b(resource|handle|file|socket|descriptor)\b.*\b(leak|not (freed|released|closed)|missing (free|release|close))\b"), "CWE-772", 0.25, None),
    # CWE-354: Improper Validation of Integrity Check Value (signature/MAC/checksum not verified)
    (re.compile(r"\b(signature|sig|mac|hmac|checksum|integrity (check|value))\b.*\b(not|missing|skipped|no)\b.*\b(verify|validation|check)\b"), "CWE-354", 0.3, None),
]
# fmt: on


def _invalidate_index_cache() -> None:
    for f in (CWE_TFIDF_MATRIX_FILE, CWE_VOCAB_FILE, CWE_INDEX_MAP_FILE):
        f.unlink(missing_ok=True)


def _load_bundled_definitions() -> dict[str, dict]:
    if not BUNDLED_DEFS_FILE.exists():
        logger.error(f"Bundled CWE definitions not found at '{BUNDLED_DEFS_FILE}'.")
        return {}
    with open(BUNDLED_DEFS_FILE, encoding="utf-8") as f:
        data = json.load(f)
    logger.info(f"Loaded {len(data)} bundled CWE definitions.")
    return data


class CWEManager:
    """
    Manage loading, caching, and querying of CWE data and search indexes.
    """

    @no_type_check
    def __init__(self):
        self._definitions: dict[str, dict] | None = None
        # Lightweight TF-IDF artifacts
        self._tfidf_matrix: np.ndarray | None = None  # shape: (num_docs, vocab_size)
        self._idf_vector: np.ndarray | None = None  # shape: (vocab_size,)
        self._vocab: dict[str, int] | None = None  # token -> column index
        self._index_to_cweid: list[str] | None = None
        self._lock = asyncio.Lock()
        self._is_initialized = False
        self._debug = False

    async def _fetch_mapping_usage(self, client: httpx.AsyncClient) -> dict[str, str]:
        """Fetch CWE XML from MITRE and extract per-CWE mapping usage."""
        try:
            logger.info(f"Fetching CWE mapping usage from '{CWE_XML_URL}'...")
            response = await client.get(CWE_XML_URL, timeout=30)
            response.raise_for_status()

            zip_file = ZipFile(io.BytesIO(response.content))
            xml_name = zip_file.namelist()[0]
            xml_bytes = zip_file.read(xml_name)

            root = ET.fromstring(xml_bytes)
            ns_match = re.match(r"\{(.+?)\}", root.tag)
            ns = f"{{{ns_match.group(1)}}}" if ns_match else ""

            usage_map: dict[str, str] = {}
            for weakness in root.iter(f"{ns}Weakness"):
                cwe_id = f"CWE-{weakness.get('ID', '')}"
                usage_el = weakness.find(f"{ns}Mapping_Notes/{ns}Usage")
                if usage_el is not None and usage_el.text:
                    usage_map[cwe_id] = usage_el.text

            logger.info(f"Extracted mapping usage for {len(usage_map)} CWEs.")
            return usage_map
        except Exception as e:
            logger.warning(f"Failed to fetch CWE mapping usage: {e}")
            return {}

    async def _fetch_and_parse_cwe_data(self) -> dict[str, dict]:
        """Fetch CWE CSVs from MITRE, parse em, and return dict."""
        defs = {}
        async with httpx.AsyncClient(
            timeout=10, headers=default_tool_http_headers
        ) as client:
            for idx, url in enumerate(CWE_URLS):
                # The first URL (699) is the source of truth for allowed CWEs
                cwe_699_view = not idx

                try:
                    logger.info(f"Fetching CWE definitions from '{url}'...")
                    response = await client.get(url)
                    response.raise_for_status()

                    zip_file = ZipFile(io.BytesIO(response.content))

                    for file_name in zip_file.namelist():
                        contents = zip_file.read(file_name).decode("utf-8")
                        reader = csv.reader(io.StringIO(contents))
                        next(reader)  # Skip header

                        for line in reader:
                            cwe_id = f"CWE-{line[0]}"
                            if cwe_id not in defs:
                                defs[cwe_id] = {
                                    "name": line[1],
                                    "description": line[4],
                                    "extended_description": line[5],
                                    "affected_resources": line[19],
                                    "notes": line[22],
                                    "disallowed": not cwe_699_view,
                                    "mapping_usage": None,
                                }
                            elif cwe_699_view:
                                logger.warning(
                                    f"CWE redefinition in CWE-699 view: {cwe_id}"
                                )
                except httpx.HTTPError as e:
                    logger.error(f"Failed to retrieve CWEs from {url}: {e}")

            usage_map = await self._fetch_mapping_usage(client)
            if not usage_map:
                bundled = _load_bundled_definitions()
                usage_map = {
                    cwe_id: entry["mapping_usage"]
                    for cwe_id, entry in bundled.items()
                    if entry.get("mapping_usage")
                }
            for cwe_id, details in defs.items():
                usage = usage_map.get(cwe_id)
                details["mapping_usage"] = usage
                if usage in ("Prohibited", "Discouraged"):
                    details["disallowed"] = True

        return defs

    @no_type_check
    async def _build_tfidf_index(
        self, cwe_data: dict[str, dict]
    ) -> tuple[np.ndarray, np.ndarray, dict[str, int], list[str]]:
        """Build/cache a TF-IDF matrix from CWE data (pure NumPy)."""
        logger.info("Building and caching new TF-IDF index...")

        def normalize(text: str) -> str:
            return text.lower()

        def tokenize(text: str) -> list[str]:
            return re.findall(r"[a-z0-9]+", text)

        # Compose corpus texts and ids (skip disallowed CWEs)
        corpus_texts: list[str] = []
        cwe_ids: list[str] = []
        for cwe_id, details in cwe_data.items():
            if details.get("disallowed"):
                continue
            text = f"{cwe_id} {details.get('name', '')} {details.get('description', '')} {details.get('extended_description', '')}"
            corpus_texts.append(normalize(text))
            cwe_ids.append(cwe_id)

        # Build vocab
        vocab: dict[str, int] = {}
        docs_tokens: list[list[str]] = []
        for text in corpus_texts:
            tokens = tokenize(text)
            docs_tokens.append(tokens)
            for tok in tokens:
                if tok not in vocab:
                    vocab[tok] = len(vocab)

        vocab_size = len(vocab)
        num_docs = len(docs_tokens)
        if self._debug:
            logger.debug(f"TF-IDF vocab size={vocab_size}, docs={num_docs}")

        # Term frequency (log-scaled)
        tf_matrix = np.zeros((num_docs, vocab_size), dtype=np.float32)
        df_counts = np.zeros(vocab_size, dtype=np.int32)
        for di, tokens in enumerate(docs_tokens):
            if not tokens:
                continue
            counts: dict[int, int] = {}
            for tok in tokens:
                ti = vocab[tok]
                counts[ti] = counts.get(ti, 0) + 1
            for ti, cnt in counts.items():
                tf_matrix[di, ti] = 1.0 + log(cnt)
                df_counts[ti] += 1

        # Inverse document frequency (smoothed)
        idf = np.log((1.0 + num_docs) / (1.0 + df_counts.astype(np.float32))) + 1.0

        # TF-IDF and L2 normalize rows
        tfidf = tf_matrix * idf
        norms = np.linalg.norm(tfidf, axis=1, keepdims=True)
        norms[norms == 0.0] = 1.0
        tfidf = tfidf / norms

        # Persist artifacts
        await asyncio.gather(
            asyncio.to_thread(np.save, str(CWE_TFIDF_MATRIX_FILE), tfidf),
            write_json_async(CWE_VOCAB_FILE, vocab),
            write_json_async(CWE_INDEX_MAP_FILE, cwe_ids),
        )

        logger.info(f"TF-IDF index built and cached at '{CACHE_DIR}'.")
        return tfidf, idf, vocab, cwe_ids

    @no_type_check
    async def initialize(self):
        """
        Initializes the manager by loading all necessary data from cache or by building it from scratch.
        This method is safe to call multiple times; it should only run its logic once.
        """
        async with self._lock:
            if self._is_initialized:
                return

            self._debug = logger.isEnabledFor(logging.DEBUG)
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            rebuild_index = False

            if CWE_DEFS_FILE.exists() and CWE_DEFS_FILE.stat().st_size > 0:
                logger.info(f"Loading CWE definitions from '{CWE_DEFS_FILE}'.")
                self._definitions = await read_json_async(CWE_DEFS_FILE)

                if not self._definitions:
                    logger.warning("Cached CWE definitions file is empty.")
                    self._definitions = None
                else:
                    sample = next(iter(self._definitions.values()), {})
                    if "mapping_usage" not in sample:
                        logger.info("CWE cache missing mapping_usage; regenerating.")
                        fetched = await self._fetch_and_parse_cwe_data()
                        if not fetched:
                            fetched = _load_bundled_definitions()
                        if fetched:
                            self._definitions = fetched
                            _invalidate_index_cache()
                            await write_json_async(CWE_DEFS_FILE, self._definitions)
                        rebuild_index = True

            if not self._definitions:
                logger.info("No valid CWE definitions in cache. Fetching from MITRE.")
                self._definitions = await self._fetch_and_parse_cwe_data()

                if not self._definitions:
                    logger.warning(
                        "MITRE fetch failed. Falling back to bundled CWE definitions."
                    )
                    self._definitions = _load_bundled_definitions()

                if self._definitions:
                    _invalidate_index_cache()
                    logger.info(f"Writing CWE definitions to '{CWE_DEFS_FILE}'.")
                    await write_json_async(CWE_DEFS_FILE, self._definitions)
                rebuild_index = True

            if (
                not rebuild_index
                and CWE_TFIDF_MATRIX_FILE.exists()
                and CWE_VOCAB_FILE.exists()
                and CWE_INDEX_MAP_FILE.exists()
            ):
                logger.info(f"Loading TF-IDF index from '{CACHE_DIR}'.")
                self._tfidf_matrix = await asyncio.to_thread(
                    np.load, str(CWE_TFIDF_MATRIX_FILE)
                )
                self._vocab = await read_json_async(CWE_VOCAB_FILE)
                self._index_to_cweid = await read_json_async(CWE_INDEX_MAP_FILE)
                # Reconstruct IDF vector from matrix sparsity as an approximation
                # (exact DF not stored; this is sufficient for ranking stability)
                nonzero = (self._tfidf_matrix > 0).astype(np.int32)
                df_counts = nonzero.sum(axis=0)
                num_docs = self._tfidf_matrix.shape[0]
                self._idf_vector = np.log((1.0 + num_docs) / (1.0 + df_counts)) + 1.0
            else:
                (
                    self._tfidf_matrix,
                    self._idf_vector,
                    self._vocab,
                    self._index_to_cweid,
                ) = await self._build_tfidf_index(self._definitions)

            self._is_initialized = True

    async def lookup_cwe(self, cwe_id: str) -> CWE | None:
        """Look up single CWE by its ID from in-memory cache."""
        validated_cwe_id = cweid_validator.validate_python(cwe_id)

        if not self._definitions:
            logger.error("CWE definitions not loaded. Please initialize the manager.")
            return None

        cwe_data = self._definitions.get(validated_cwe_id)
        if cwe_data:
            return CWE(cwe_id=validated_cwe_id, **cwe_data)

        return CWE(
            cwe_id=validated_cwe_id,
            name="UNKNOWN",
            description="UNKNOWN",
            extended_description="UNKNOWN",
            affected_resources="UNKNOWN",
            notes="UNKNOWN",
            disallowed=True,
            score=0.0,
        )

    @no_type_check
    async def search_cwes(self, query: str, top_k: int = 12) -> list[CWE]:
        """Perform lightweight TF-IDF cosine-similarity search for CWEs."""
        if (
            self._tfidf_matrix is None
            or self._idf_vector is None
            or self._vocab is None
            or not self._index_to_cweid
            or not self._definitions
        ):
            logger.error("Search artifacts not loaded. Please initialize the manager.")
            return []

        # Tokenize and build query TF-IDF vector
        def tokenize(text: str) -> list[str]:
            return re.findall(r"[a-z0-9]+", text.lower())

        tokens = tokenize(query)
        if not tokens:
            return []

        vocab = self._vocab
        counts: dict[int, int] = {}
        for tok in tokens:
            if tok in vocab:
                ti = vocab[tok]
                counts[ti] = counts.get(ti, 0) + 1

        if not counts:
            return []

        q_vec = np.zeros(self._idf_vector.shape[0], dtype=np.float32)
        for ti, cnt in counts.items():
            q_vec[ti] = 1.0 + log(cnt)
        q_vec *= self._idf_vector
        norm = np.linalg.norm(q_vec)
        if norm > 0:
            q_vec = q_vec / norm

        sims = self._tfidf_matrix @ q_vec  # cosine similarity

        # Heuristic boosts for common CWE patterns to improve ranking
        boosts: dict[int, float] = {}
        hints: dict[int, str] = {}
        for pattern, cwe_id, boost, hint in KEYWORD_BOOSTS:
            if pattern.search(query):
                try:
                    idx = self._index_to_cweid.index(cwe_id)
                except ValueError:
                    continue
                boosts[idx] = max(boosts.get(idx, 0.0), boost)
                if hint:
                    hints[idx] = hint
        if boosts:
            sims = sims.copy()
            for idx, add in boosts.items():
                sims[idx] += add
        k = min(top_k, sims.shape[0])
        if k <= 0:
            return []
        top_idx = np.argpartition(-sims, kth=k - 1)[:k]
        top_idx = top_idx[np.argsort(-sims[top_idx])]

        results: list[CWE] = []
        for idx in top_idx:
            score = float(sims[idx])
            if score < SIMILARITY_THRESHOLD:
                continue
            cwe_id = self._index_to_cweid[idx]
            cwe_details = self._definitions.get(cwe_id)
            if cwe_details and not cwe_details["disallowed"]:
                logger.debug(f"Matched on allowed {cwe_id} with score: {score:.4f}")
                overrides: dict = {}
                if idx in hints:
                    overrides["name"] = f"{cwe_details['name']} — {hints[idx]}"
                results.append(
                    CWE(cwe_id=cwe_id, score=min(score, 1.0), **{**cwe_details, **overrides})
                )
        return results

    def get_allowed_cwe_ids(self) -> list[CWEID]:
        """Return list of all allowed CWE IDs from in-memory cache."""

        cwe_tool_allowed_cwe_ids = os.getenv("AEGIS_CWE_TOOL_ALLOWED_CWE_IDS", "")
        if cwe_tool_allowed_cwe_ids:
            return cwe_tool_allowed_cwe_ids.split(",")
        if not self._definitions:
            logger.error("CWE definitions not loaded. Please initialize the manager.")
            return []
        return [
            cwe_id
            for cwe_id, details in self._definitions.items()
            if not details.get("disallowed")
        ]


# these are aiofiles helper funcs
async def read_json_async(path: Path) -> dict | list:
    async with aiofiles.open(path, "r", encoding="utf-8") as f:
        return json.loads(await f.read())


async def write_json_async(path: Path, data: dict | list):
    async with aiofiles.open(path, "w", encoding="utf-8") as f:
        await f.write(json.dumps(data, indent=2))


# Init the manager
cwe_manager = CWEManager()


@Tool
async def search_cwes(ctx: RunContext, inputs: CWESearchInput) -> list[CWE]:
    """Perform semantic search to find the most relevant CWEs based on a query."""
    await cwe_manager.initialize()  # Ensures data is loaded, but only runs once

    # initiate the search query
    query = inputs.query.lower().replace("-", " ")
    result = await cwe_manager.search_cwes(query)

    # log the search query and the resulting CWE list (debug only)
    cwe_list = [cwe.cwe_id for cwe in result]
    logger.debug(f"search_cwes(query='{query}') = {cwe_list}")

    return result


@Tool
async def retrieve_cwes(ctx: RunContext, inputs: CWEToolInput) -> list[CWE]:
    """Look up CWE definitions by IDs."""
    await cwe_manager.initialize()
    logger.debug(f"Retrieving definitions for CWEs: {inputs.cwe_ids}")

    tasks = [cwe_manager.lookup_cwe(cwe_id) for cwe_id in inputs.cwe_ids]
    results = await asyncio.gather(*tasks)

    return [cwe for cwe in results if cwe and not cwe.disallowed]


@Tool
async def retrieve_allowed_cwe_ids(ctx: RunContext) -> list[CWEID]:
    """Retrieve list of allowed CWE IDs."""
    await cwe_manager.initialize()
    logger.debug("Retrieving all allowed CWE-IDs.")
    return cwe_manager.get_allowed_cwe_ids()


toolset = FunctionToolset(
    tools=[search_cwes, retrieve_cwes, retrieve_allowed_cwe_ids],
)

cwe_toolset = toolset.prefixed("mitre_cwe")
