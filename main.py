import argparse
import asyncio
import hashlib
import os
import re
import time
from dataclasses import dataclass

from ipv8.community import Community, CommunitySettings
from ipv8.configuration import ConfigBuilder, Strategy, WalkerDefinition, default_bootstrap_defs
from ipv8.lazy_community import lazy_wrapper
from ipv8.messaging.payload import Payload
from ipv8.peer import Peer
from ipv8.peerdiscovery.network import PeerObserver
from ipv8_service import IPv8


COMMUNITY_ID = bytes.fromhex("2c1cc6e35ff484f99ebdfb6108477783c0102881")

SERVER_PUBLIC_KEY_HEX = (
    "4c69624e61434c504b3a86b23934a28d669c390e2d1fc0b0870706c4591cc0cb178bc5a811da6d87d27ef319b2638ef60cc8d119724f4c53a1ebfad919c3ac4136c501ce5c09364e0ebb"
)

DIFFICULTY_BITS = 28
MAX_NONCE = 2**63 - 1


class SubmissionPayload(Payload):
    """
    message_id = 1
    email: varlenHutf8
    github_url: varlenHutf8
    nonce: q
    """

    msg_id = 1
    format_list = ["varlenHutf8", "varlenHutf8", "q"]

    def __init__(self, email: str, github_url: str, nonce: int) -> None:
        self.email = email
        self.github_url = github_url
        self.nonce = nonce

    def to_pack_list(self):
        return [
            ("varlenHutf8", self.email),
            ("varlenHutf8", self.github_url),
            ("q", self.nonce),
        ]

    @classmethod
    def from_unpack_list(cls, email: str, github_url: str, nonce: int):
        return cls(email, github_url, nonce)


class ResponsePayload(Payload):
    """
    message_id = 2
    success: ?
    message: varlenHutf8
    """

    msg_id = 2
    format_list = ["?", "varlenHutf8"]

    def __init__(self, success: bool, message: str) -> None:
        self.success = success
        self.message = message

    def to_pack_list(self):
        return [
            ("?", self.success),
            ("varlenHutf8", self.message),
        ]

    @classmethod
    def from_unpack_list(cls, success: bool, message: str):
        return cls(success, message)


def validate_inputs(email: str, github_url: str) -> None:
    email_bytes = email.encode("utf-8")
    url_bytes = github_url.encode("utf-8")

    if "\n" in email or "\n" in github_url:
        raise ValueError("Email and GitHub URL must not contain newlines.")

    if not email.endswith("@tudelft.nl") and not email.endswith("@student.tudelft.nl"):
        raise ValueError("Email must end in @tudelft.nl or @student.tudelft.nl.")

    if len(email_bytes) > 254:
        raise ValueError("Email is too long.")

    if not github_url or len(url_bytes) > 512:
        raise ValueError("GitHub URL must be non-empty and <= 512 bytes.")

    if re.search(r"[\s\x00-\x1f\x7f]", github_url):
        raise ValueError("GitHub URL must not contain whitespace or control characters.")


def has_leading_zero_bits(digest: bytes, bits: int) -> bool:
    full_zero_bytes = bits // 8
    remaining_bits = bits % 8

    if digest[:full_zero_bytes] != b"\x00" * full_zero_bytes:
        return False

    if remaining_bits == 0:
        return True

    next_byte = digest[full_zero_bytes]
    threshold = 1 << (8 - remaining_bits)
    return next_byte < threshold


def mine_pow(email: str, github_url: str, start_nonce: int = 0) -> int:
    """
    Searches for nonce such that:

    SHA256(email_utf8 + b"\\n" + github_url_utf8 + b"\\n" + nonce.to_bytes(8, "big"))

    has 28 leading zero bits.
    """

    prefix = email.encode("utf-8") + b"\n" + github_url.encode("utf-8") + b"\n"

    nonce = start_nonce
    started = time.time()
    last_report = started

    print(f"Mining from nonce {nonce}...")

    while nonce <= MAX_NONCE:
        digest = hashlib.sha256(prefix + nonce.to_bytes(8, "big", signed=False)).digest()

        if has_leading_zero_bits(digest, DIFFICULTY_BITS):
            elapsed = time.time() - started
            print(f"Found nonce: {nonce}")
            print(f"Hash: {digest.hex()}")
            print(f"Elapsed: {elapsed:.1f}s")
            return nonce

        nonce += 1

        now = time.time()
        if now - last_report >= 5:
            rate = (nonce - start_nonce) / max(now - started, 1e-9)
            print(f"Checked up to nonce {nonce:,} | {rate:,.0f} hashes/s")
            last_report = now

    raise RuntimeError("No valid nonce found in signed int64 range.")


class Lab1Community(Community, PeerObserver):
    community_id = COMMUNITY_ID

    def __init__(self, settings: CommunitySettings) -> None:
        super().__init__(settings)

        self.add_message_handler(ResponsePayload, self.on_response)

        self.email: str | None = None
        self.github_url: str | None = None
        self.nonce: int | None = None
        self.done = asyncio.Event()
        self.submitted = False

    def started(self) -> None:
        self.network.add_peer_observer(self)

        async def periodic_submit_attempt() -> None:
            await self.try_submit_to_server()

        self.register_task(
            "submit_to_server",
            periodic_submit_attempt,
            interval=1.0,
            delay=0.0,
        )

    def configure_submission(self, email: str, github_url: str, nonce: int) -> None:
        self.email = email
        self.github_url = github_url
        self.nonce = nonce

    def is_server_peer(self, peer: Peer) -> bool:
        return peer.public_key.key_to_bin().hex() == SERVER_PUBLIC_KEY_HEX

    def on_peer_added(self, peer: Peer) -> None:
        if self.is_server_peer(peer):
            print("Discovered verified server peer.")

    def on_peer_removed(self, peer: Peer) -> None:
        pass

    async def try_submit_to_server(self) -> None:
        if self.submitted:
            return

        if self.email is None or self.github_url is None or self.nonce is None:
            return

        for peer in self.get_peers():
            if not self.is_server_peer(peer):
                continue

            print("Sending authenticated submission to verified server...")
            self.ez_send(peer, SubmissionPayload(self.email, self.github_url, self.nonce))
            self.submitted = True
            return

        print(f"Known peers: {len(self.get_peers())}. Verified server not found yet.")

    @lazy_wrapper(ResponsePayload)
    def on_response(self, peer: Peer, payload: ResponsePayload) -> None:
        if not self.is_server_peer(peer):
            print("Ignoring response from non-server peer.")
            return

        print("Server response:")
        print(f"success = {payload.success}")
        print(f"message = {payload.message}")

        self.done.set()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--email", required=True)
    parser.add_argument("--github-url", required=True)
    parser.add_argument("--key", default="lab1_identity.pem")
    parser.add_argument("--nonce", type=int, default=None)
    parser.add_argument("--start-nonce", type=int, default=0)
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()

    email = args.email.strip()
    github_url = args.github_url.strip()

    validate_inputs(email, github_url)

    if args.nonce is None:
        nonce = mine_pow(email, github_url, args.start_nonce)
    else:
        nonce = args.nonce
        prefix = email.encode("utf-8") + b"\n" + github_url.encode("utf-8") + b"\n"
        digest = hashlib.sha256(prefix + nonce.to_bytes(8, "big", signed=False)).digest()
        if not has_leading_zero_bits(digest, DIFFICULTY_BITS):
            raise ValueError(f"Provided nonce is invalid. Hash was {digest.hex()}")
        print(f"Using provided valid nonce: {nonce}")
        print(f"Hash: {digest.hex()}")

    builder = ConfigBuilder().clear_keys().clear_overlays()

    # "medium" is the usual curve25519 IPv8 key setup.
    # Preserve this .pem file. It is your identity for later labs.
    builder.add_key("lab1 key", "curve25519", args.key)

    builder.set_port(args.port)

    builder.add_overlay(
        "Lab1Community",
        "lab1 key",
        [
            WalkerDefinition(Strategy.RandomWalk, 60, {"timeout": 1.0}),
            WalkerDefinition(
                Strategy.EdgeWalk,
                60,
                {
                    "edge_length": 4,
                    "neighborhood_size": 8,
                    "edge_timeout": 3.0,
                },
            ),
        ],
        default_bootstrap_defs,
        {},
        [("started",)],
    )

    ipv8 = IPv8(
        builder.finalize(),
        extra_communities={"Lab1Community": Lab1Community},
    )

    await ipv8.start()

    overlay = next(
        overlay for overlay in ipv8.overlays if isinstance(overlay, Lab1Community)
    )
    overlay.configure_submission(email, github_url, nonce)

    print("IPv8 started.")
    print(f"Public key: {overlay.my_peer.public_key.key_to_bin().hex()}")
    print(f"Private key file: {args.key}")
    print("Waiting for server response...")

    try:
        await overlay.done.wait()
    finally:
        await ipv8.stop()


if __name__ == "__main__":
    asyncio.run(main())