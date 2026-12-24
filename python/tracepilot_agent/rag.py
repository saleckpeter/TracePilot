from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from rank_bm25 import BM25Okapi

from .schemas import CitationHit


PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_KNOWLEDGE_DIR = PACKAGE_DIR / "knowledge"

# Small, domain-justified bilingual glossary. It maps individual terms and
# short stock phrases, never whole example sentences or case IDs.
_PHRASE_GLOSSARY: dict[str, str] = {
    "impossible travel": "不可能 旅行",
    "password spraying": "密码 喷洒",
    "password spray": "密码 喷洒",
    "account takeover": "账号 接管",
    "legacy authentication": "旧版 认证 旧协议",
    "legacy auth": "旧版 认证 旧协议",
    "failed logins": "认证 失败 登录",
    "failed authentication": "认证 失败",
    "suspicious process chain": "可疑 进程 链 进程链",
    "signed process": "签名 进程",
    "trusted destination": "可信 目标",
    "corporate vpn": "企业 vpn 公司",
    "managed vpn": "受管 企业 vpn",
    "device fingerprint": "设备 指纹 设备指纹",
    "sensitive content": "敏感 内容",
    "sensitive data": "敏感 数据",
    "data transfer": "数据 外传",
    "data exfiltration": "数据 外传 外传",
    "approved automation": "批准 自动化",
    "approved deployment": "批准 部署",
    "process chain": "进程 链 进程链",
    "threat intelligence": "威胁 情报",
    "risk score": "风险 评分",
    "citation ids": "引用 编号",
    "citation id": "引用 编号",
    "evidence ids": "证据 编号",
    "evidence id": "证据 编号",
    "knowledge base": "知识库",
    "tool calls": "工具 调用",
    "tool budget": "工具 预算",
    "document delivery": "文档 投递",
}
_TOKEN_GLOSSARY: dict[str, str] = {
    "approved": "批准",
    "approval": "批准",
    "authorized": "批准",
    "signed": "签名",
    "signature": "签名",
    "deployment": "部署",
    "deploy": "部署",
    "script": "脚本",
    "trusted": "可信",
    "trust": "可信",
    "internal": "内部",
    "external": "外部",
    "destination": "目标",
    "target": "目标",
    "device": "设备",
    "fingerprint": "指纹",
    "legacy": "旧版 旧协议",
    "success": "成功",
    "successful": "成功",
    "succeeded": "成功",
    "failed": "失败",
    "failure": "失败",
    "failures": "失败",
    "login": "登录 认证",
    "logins": "登录 认证",
    "logon": "登录 认证",
    "authentication": "认证",
    "auth": "认证",
    "password": "密码",
    "spraying": "喷洒",
    "spray": "喷洒",
    "suspicious": "可疑",
    "process": "进程",
    "processes": "进程",
    "persistence": "持久化",
    "malicious": "恶意",
    "content": "内容",
    "sensitive": "敏感",
    "upload": "上传",
    "uploads": "上传",
    "uploading": "上传",
    "download": "下载",
    "downloads": "下载",
    "backup": "备份",
    "evidence": "证据",
    "citation": "引用",
    "citations": "引用",
    "risk": "风险",
    "score": "评分",
    "scoring": "评分",
    "knowledge": "知识",
    "logs": "日志",
    "log": "日志",
    "escalation": "升级",
    "escalate": "升级",
    "policy": "规则 策略",
    "playbook": "手册",
    "response": "响应",
    "triage": "分诊",
    "investigation": "调查",
    "investigate": "调查",
    "alert": "告警",
    "alerts": "告警",
    "asset": "资产",
    "assets": "资产",
    "privileged": "特权",
    "many": "多次",
}


def tokenize(text: str) -> list[str]:
    normalized = text.lower()
    latin_tokens = re.findall(r"[a-z0-9][a-z0-9_.:/-]*", normalized)
    cjk_blocks = re.findall(r"[\u4e00-\u9fff]+", normalized)
    cjk_tokens: list[str] = []
    for block in cjk_blocks:
        cjk_tokens.extend(block)
        cjk_tokens.extend(block[index : index + 2] for index in range(len(block) - 1))
    return latin_tokens + cjk_tokens


def expand_query_tokens(query: str) -> list[str]:
    """Raw query tokens plus a bounded bilingual term expansion."""
    base_tokens = tokenize(query)
    if not base_tokens:
        return []
    normalized = " ".join(query.lower().split())
    extra: list[str] = []
    for phrase, expansion in _PHRASE_GLOSSARY.items():
        if re.search(rf"(?<![a-z0-9]){re.escape(phrase)}(?![a-z0-9])", normalized):
            extra.extend(tokenize(expansion))
    token_set = set(base_tokens)
    for token, expansion in _TOKEN_GLOSSARY.items():
        if token in token_set:
            extra.extend(tokenize(expansion))
    return list(dict.fromkeys([*base_tokens, *extra]))


def _matches_topic(terms: set[str], tokens: tuple[str, ...]) -> bool:
    """Score individual Han characters, but never select a hit on those alone."""
    shared = terms.intersection(tokens)
    # Long queries often share one incidental bigram with unrelated text.
    # Keep short keywords and exact technical terms such as MFA searchable.
    return len(shared) >= (2 if len(terms) > 3 else 1) or any(
        token.isascii() and len(token) >= 3 for token in shared
    )


@dataclass(frozen=True)
class KnowledgeChunk:
    source_id: str
    chunk_id: str
    title: str
    heading: str
    content: str
    tokens: tuple[str, ...]

    @property
    def searchable_text(self) -> str:
        return f"{self.title}\n{self.heading}\n{self.content}"


def split_markdown(source: Path) -> list[KnowledgeChunk]:
    raw = source.read_text(encoding="utf-8")
    lines = raw.splitlines()
    title = source.stem
    sections: list[tuple[str, list[str]]] = []
    current_heading = "文档概述"
    current_lines: list[str] = []

    for line in lines:
        if line.startswith("# "):
            title = line[2:].strip()
            continue
        if line.startswith("## "):
            if current_lines and any(item.strip() for item in current_lines):
                sections.append((current_heading, current_lines))
            current_heading = line[3:].strip()
            current_lines = []
            continue
        current_lines.append(line)

    if current_lines and any(item.strip() for item in current_lines):
        sections.append((current_heading, current_lines))

    source_id = re.sub(r"[^A-Z0-9]+", "-", source.stem.upper()).strip("-")
    chunks: list[KnowledgeChunk] = []
    for index, (heading, content_lines) in enumerate(sections, start=1):
        content = "\n".join(content_lines).strip()
        if not content:
            continue
        chunk_id = f"KB-{source_id}-{index:02d}"
        searchable = f"{title}\n{heading}\n{content}"
        chunks.append(
            KnowledgeChunk(
                source_id=source_id,
                chunk_id=chunk_id,
                title=title,
                heading=heading,
                content=content,
                tokens=tuple(tokenize(searchable)),
            )
        )
    return chunks


class SecurityKnowledgeBase:
    def __init__(self, knowledge_dir: str | Path = DEFAULT_KNOWLEDGE_DIR):
        self.knowledge_dir = Path(knowledge_dir)
        self.chunks: list[KnowledgeChunk] = []
        self._bm25: BM25Okapi | None = None

    def load(self) -> None:
        chunks: list[KnowledgeChunk] = []
        for source in sorted(self.knowledge_dir.glob("*.md")):
            chunks.extend(split_markdown(source))
        if not chunks:
            raise ValueError(f"No knowledge documents found in {self.knowledge_dir}")
        self.chunks = chunks
        self._bm25 = BM25Okapi([list(chunk.tokens) for chunk in chunks])

    def search(
        self,
        query: str,
        top_k: int = 3,
        *,
        expand_terms: bool = True,
        include_zero: bool = False,
    ) -> list[CitationHit]:
        """Return positive BM25 hits; zero-score placeholders are excluded by default.

        ``include_zero=True`` and ``expand_terms=False`` reproduce the legacy raw
        baseline for the offline retrieval evaluation only.
        """
        if not self.chunks or self._bm25 is None:
            self.load()
        query_tokens = (
            expand_query_tokens(query) if expand_terms else tokenize(query)
        )
        if not query_tokens:
            return []

        scores = self._bm25.get_scores(query_tokens)
        pairs = list(zip(self.chunks, scores, strict=True))
        if not include_zero:
            pairs = [item for item in pairs if float(item[1]) > 0.0]
            if expand_terms and re.search(r"[\u4e00-\u9fff]", query):
                terms = {token for token in query_tokens if len(token) > 1}
                pairs = [item for item in pairs if _matches_topic(terms, item[0].tokens)]
        ranked = sorted(pairs, key=lambda item: item[1], reverse=True)[
            : max(1, min(top_k, 8))
        ]

        return [
            CitationHit(
                source_id=chunk.source_id,
                chunk_id=chunk.chunk_id,
                title=chunk.title,
                heading=chunk.heading,
                content=chunk.content,
                score=round(float(score), 4),
            )
            for chunk, score in ranked
        ]
