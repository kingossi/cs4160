import argparse
import asyncio
from typing import Sequence

from ipv8.community import Community, CommunitySettings
from ipv8.configuration import ConfigBuilder, Strategy, WalkerDefinition, default_bootstrap_defs
from ipv8.lazy_community import lazy_wrapper
from ipv8.messaging.payload import Payload
from ipv8.peer import Peer
from ipv8.peerdiscovery.network import PeerObserver
from ipv8_service import IPv8


COMMUNITY_ID = bytes.fromhex("4c61623247726f75705369676e696e6732303236")

SERVER_PUBLIC_KEY_HEX = (
    "4c69624e61434c504b3a82e33614a342774e084af80835838d6dbdb64a537d3d"
    "db6c1d82011a7f101553cda40cf5fa0e0fc23abd0a9c4f81322282c5b34566f6"
    "b8401f5f683031e60c96"
)

# this we have to change to our public keys
#
TEAM_MEMBER_KEYS_HEX = [
    #ossi
    "4c69624e61434c504b3ae46676ba012e13d7e989930de441c5c74387a43d9b4c6d6f5037c783fa657c416a7791a2b1d45529e6804900465ec1608d64930f43f91b7c282fdec7b442d609",
    "REPLACE_WITH_MEMBER_2_PUBLIC_KEY_HEX",
    "REPLACE_WITH_MEMBER_3_PUBLIC_KEY_HEX",
]


class RegisterPayload(Payload):
    msg_id = 1
    format_list = ["varlenH", "varlenH", "varlenH"]

    def __init__(self, member1_key: bytes, member2_key: bytes, member3_key: bytes) -> None:
        self.member1_key = member1_key
        self.member2_key = member2_key
        self.member3_key = member3_key

    def to_pack_list(self):
        return [
            ("varlenH", self.member1_key),
            ("varlenH", self.member2_key),
            ("varlenH", self.member3_key),
        ]

    @classmethod
    def from_unpack_list(cls, member1_key: bytes, member2_key: bytes, member3_key: bytes):
        return cls(member1_key, member2_key, member3_key)


class RegistrationResponsePayload(Payload):
    msg_id = 2
    format_list = ["?", "varlenHutf8", "varlenHutf8"]

    def __init__(self, success: bool, group_id: str, message: str) -> None:
        self.success = success
        self.group_id = group_id
        self.message = message

    def to_pack_list(self):
        return [
            ("?", self.success),
            ("varlenHutf8", self.group_id),
            ("varlenHutf8", self.message),
        ]

    @classmethod
    def from_unpack_list(cls, success: bool, group_id: str, message: str):
        return cls(success, group_id, message)


def normalize_public_key_hex(key_hex: str) -> str:
    normalized = key_hex.strip().lower()
    if normalized.startswith("0x"):
        normalized = normalized[2:]

    if not normalized:
        raise ValueError("Public key hex must not be empty.")

    try:
        bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid public key hex: {key_hex}") from exc

    return normalized


def resolve_member_keys(raw_member_keys: Sequence[str]) -> list[str]:
    normalized_keys = [normalize_public_key_hex(key) for key in raw_member_keys]

    if len(normalized_keys) != 3:
        raise ValueError("Exactly 3 member public keys are required.")

    if len(set(normalized_keys)) != 3:
        raise ValueError("Duplicate member public keys are not allowed.")

    return normalized_keys


class Lab2RegistrationCommunity(Community, PeerObserver):
    community_id = COMMUNITY_ID

    def __init__(self, settings: CommunitySettings) -> None:
        super().__init__(settings)

        self.add_message_handler(RegistrationResponsePayload, self.on_registration_response)

        self.member_keys_hex: list[str] = []
        self.done = asyncio.Event()
        self.registration_sent = False

    def started(self) -> None:
        self.network.add_peer_observer(self)

        async def periodic_register_attempt() -> None:
            await self.try_register_group()

        self.register_task(
            "register_group",
            periodic_register_attempt,
            interval=1.0,
            delay=0.0,
        )

    def configure_registration(self, member_keys_hex: Sequence[str]) -> None:
        self.member_keys_hex = list(member_keys_hex)

    def is_server_peer(self, peer: Peer) -> bool:
        return peer.public_key.key_to_bin().hex() == SERVER_PUBLIC_KEY_HEX

    def on_peer_added(self, peer: Peer) -> None:
        if self.is_server_peer(peer):
            print("Discovered verified Lab 2 server peer.")

    def on_peer_removed(self, peer: Peer) -> None:
        pass

    async def try_register_group(self) -> None:
        if self.registration_sent or len(self.member_keys_hex) != 3:
            return

        member_keys = [bytes.fromhex(key_hex) for key_hex in self.member_keys_hex]

        for peer in self.get_peers():
            if not self.is_server_peer(peer):
                continue

            print("Sending registration of group to server")
            self.ez_send(peer, RegisterPayload(*member_keys))
            self.registration_sent = True
            return

        print(f"Known peers: {len(self.get_peers())}. Sever lab 2 not found.")

    @lazy_wrapper(RegistrationResponsePayload)
    def on_registration_response(self, peer: Peer, payload: RegistrationResponsePayload) -> None:
        if not self.is_server_peer(peer):
            print("Ignoring registration response from  peer thats not server.")
            return

        print("Lab 2 registration response:")
        print(f"success = {payload.success}")
        print(f"group_id = {payload.group_id}")
        print(f"message = {payload.message}")
        self.done.set()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--key", default="lab1_identity.pem")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument(
        "--member-key",
        action="append",
        dest="member_keys",
        help="Member public key in hex. Pass exactly 3 in canonical registration order.",
    )
    args = parser.parse_args()

    raw_member_keys = args.member_keys if args.member_keys is not None else TEAM_MEMBER_KEYS_HEX
    member_keys_hex = resolve_member_keys(raw_member_keys)

    builder = ConfigBuilder().clear_keys().clear_overlays()
    builder.add_key("lab2 key", "curve25519", args.key)
    builder.set_port(args.port)

    builder.add_overlay(
        "Lab2RegistrationCommunity",
        "lab2 key",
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
        extra_communities={"Lab2RegistrationCommunity": Lab2RegistrationCommunity},
    )

    await ipv8.start()

    overlay = next(
        overlay for overlay in ipv8.overlays if isinstance(overlay, Lab2RegistrationCommunity)
    )
    overlay.configure_registration(member_keys_hex)

    my_public_key_hex = overlay.my_peer.public_key.key_to_bin().hex()
    if my_public_key_hex not in member_keys_hex:
        await ipv8.stop()
        raise ValueError(
            "The local key is not one of the 3 registered member keys. "
            "The server will reject this registration."
        )

    print("IPv8 started for Lab 2 registration.")
    print(f"My public key: {my_public_key_hex}")
    print("Canonical member order:")
    for index, member_key_hex in enumerate(member_keys_hex, start=1):
        print(f"  {index}. {member_key_hex}")
    print("Waiting for registration response...")

    try:
        await overlay.done.wait()
    finally:
        await ipv8.stop()


if __name__ == "__main__":
    asyncio.run(main())
