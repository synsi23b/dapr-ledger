from __future__ import annotations

import inspect
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any


class ResourceNotFoundError(Exception):
    """Test double matching Azure ResourceNotFoundError by class name."""


class ResourceExistsError(Exception):
    """Test double matching Azure ResourceExistsError by class name."""


class ResourceModifiedError(Exception):
    """Test double matching Azure ResourceModifiedError by class name."""


def _unwrap_blob_entry(entry: bytes | tuple[bytes, str]) -> tuple[bytes, str]:
    if isinstance(entry, tuple):
        return entry
    return entry, "1"


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class FakeDownloadStream:
    """In-memory Azure Blob download stream supporting properties.etag and readall()."""

    def __init__(self, data: bytes, etag: str) -> None:
        self._data = data
        self.properties = SimpleNamespace(etag=etag)

    async def readall(self) -> bytes:
        return self._data


class FakeBlobClient:
    """In-memory Azure BlobClient supporting conditional uploads and fault hooks."""

    def __init__(self, service: FakeBlobServiceClient, container: str, name: str) -> None:
        self._service = service
        self._container = container
        self._name = name

    async def download_blob(self) -> FakeDownloadStream:
        if self._service.fail_next is not None:
            err = self._service.fail_next
            self._service.fail_next = None
            raise err
        if self._service.on_download is not None:
            await _maybe_await(self._service.on_download(self._container, self._name))
        bucket = self._service.containers.get(self._container, {})
        if self._name not in bucket:
            raise ResourceNotFoundError(self._name)
        data, etag = _unwrap_blob_entry(bucket[self._name])
        return FakeDownloadStream(data, etag)

    async def upload_blob(
        self,
        data: bytes,
        *,
        overwrite: bool = False,
        if_none_match: str | None = None,
        etag: str | None = None,
        match_condition: Any = None,
        metadata: dict[str, str] | None = None,
    ) -> dict[str, str]:
        if self._service.fail_next is not None:
            err = self._service.fail_next
            self._service.fail_next = None
            raise err
        if self._service.on_upload is not None:
            await _maybe_await(self._service.on_upload(self._container, self._name, data))
        bucket = self._service.containers.setdefault(self._container, {})
        existing = _unwrap_blob_entry(bucket[self._name]) if self._name in bucket else None
        if if_none_match == "*" and existing is not None:
            raise ResourceExistsError(self._name)
        if etag is not None and (existing is None or existing[1] != etag):
            raise ResourceModifiedError(self._name)
        next_ver = (int(existing[1]) + 1) if existing else 1
        new_etag = str(next_ver)
        bucket[self._name] = (data, new_etag)
        if metadata is not None:
            self._service.metadata[(self._container, self._name)] = dict(metadata)
        return {"etag": new_etag}

    async def delete_blob(
        self,
        *,
        etag: str | None = None,
        match_condition: Any = None,
    ) -> None:
        if self._service.fail_next is not None:
            err = self._service.fail_next
            self._service.fail_next = None
            raise err
        bucket = self._service.containers.get(self._container, {})
        if self._name not in bucket:
            raise ResourceNotFoundError(self._name)
        _, cur_etag = _unwrap_blob_entry(bucket[self._name])
        if etag is not None and cur_etag != etag:
            raise ResourceModifiedError(self._name)
        del bucket[self._name]
        self._service.metadata.pop((self._container, self._name), None)


class FakeContainerClient:
    """In-memory Azure ContainerClient supporting create_container and list_blobs."""

    def __init__(self, service: FakeBlobServiceClient, name: str) -> None:
        self._service = service
        self._name = name

    async def create_container(self) -> None:
        if self._service.on_create_container is not None:
            await _maybe_await(self._service.on_create_container(self._name))
        if self._name in self._service.containers:
            raise ResourceExistsError(self._name)
        self._service.containers[self._name] = {}

    async def list_blobs(self, *, name_starts_with: str = "", include: list[str] | None = None):
        bucket = self._service.containers.get(self._name, {})
        with_meta = bool(include and "metadata" in include)
        for blob_name in sorted(bucket):
            if blob_name.startswith(name_starts_with):
                data, etag = _unwrap_blob_entry(bucket[blob_name])
                lm = self._service.last_modified.get((self._name, blob_name))
                if with_meta:
                    yield SimpleNamespace(
                        name=blob_name,
                        size=len(data),
                        etag=etag,
                        last_modified=lm,
                        metadata=self._service.metadata.get((self._name, blob_name)),
                    )
                else:
                    yield SimpleNamespace(
                        name=blob_name, size=len(data), etag=etag, last_modified=lm
                    )

    async def walk_blobs(self, *, name_starts_with: str = "", delimiter: str = "/"):
        bucket = self._service.containers.get(self._name, {})
        seen_prefixes: set[str] = set()
        for blob_name in sorted(bucket):
            if not blob_name.startswith(name_starts_with):
                continue
            rest = blob_name[len(name_starts_with) :]
            if delimiter and delimiter in rest:
                prefix = name_starts_with + rest.split(delimiter, 1)[0] + delimiter
                if prefix not in seen_prefixes:
                    seen_prefixes.add(prefix)
                    yield SimpleNamespace(name=prefix)
            else:
                data, etag = _unwrap_blob_entry(bucket[blob_name])
                yield SimpleNamespace(
                    name=blob_name,
                    size=len(data),
                    etag=etag,
                    last_modified=self._service.last_modified.get((self._name, blob_name)),
                )


class FakeBlobServiceClient:
    """Shared in-memory Azure BlobServiceClient fake for unit and integration tests."""

    def __init__(
        self,
        containers: dict[str, dict[str, bytes | tuple[bytes, str]]] | None = None,
        *,
        on_create_container: Callable[[str], Any] | None = None,
        on_upload: Callable[[str, str, bytes], Any] | None = None,
        on_download: Callable[[str, str], Any] | None = None,
    ) -> None:
        self.containers: dict[str, dict[str, bytes | tuple[bytes, str]]] = (
            {k: dict(v) for k, v in containers.items()} if containers is not None else {}
        )
        self.metadata: dict[tuple[str, str], dict[str, str]] = {}
        self.last_modified: dict[tuple[str, str], Any] = {}
        self.closed = False
        self.fail_next: Exception | None = None
        self.on_create_container = on_create_container
        self.on_upload = on_upload
        self.on_download = on_download

    def get_container_client(self, name: str) -> FakeContainerClient:
        return FakeContainerClient(self, name)

    def get_blob_client(self, container: str, blob: str) -> FakeBlobClient:
        return FakeBlobClient(self, container, blob)

    async def close(self) -> None:
        self.closed = True
