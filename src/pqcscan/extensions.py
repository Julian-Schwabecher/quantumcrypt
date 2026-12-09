"""Places the next inventories will plug in. The default scan does not call them."""

from __future__ import annotations

from pqcscan.model import RawFinding


class InventoryExtension:
    name = "extension"
    reason = "This inventory is not implemented."

    def discover(self, target: str) -> list[RawFinding]:
        raise NotImplementedError(self.reason)


class AwsKmsInventory(InventoryExtension):
    name = "aws-kms"
    reason = "AWS KMS inventory is not in this version. The scan does not call AWS."


class GcpKmsInventory(InventoryExtension):
    name = "gcp-kms"
    reason = "Cloud KMS inventory is not in this version. The scan does not call Google Cloud."


class AzureKeyVaultInventory(InventoryExtension):
    name = "azure-keyvault"
    reason = "Azure Key Vault inventory is not in this version. The scan does not call Azure."


class SshHostInventory(InventoryExtension):
    name = "ssh"
    reason = "SSH host scanning is not in this version. Use pqcscan tls for HTTPS listeners."


EXTENSIONS: dict[str, InventoryExtension] = {
    "aws-kms": AwsKmsInventory(),
    "gcp-kms": GcpKmsInventory(),
    "azure-keyvault": AzureKeyVaultInventory(),
    "ssh": SshHostInventory(),
}
