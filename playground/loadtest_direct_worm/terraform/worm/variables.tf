variable "prefix" {
  description = "Short lowercase alphanumeric prefix for Azure resource names."
  type        = string
  default     = "dldw"

  validation {
    condition     = can(regex("^[a-z0-9]{2,12}$", var.prefix))
    error_message = "prefix must be 2-12 lowercase alphanumeric characters."
  }
}

variable "location" {
  description = "Azure region for the WORM storage account and shared VNet."
  type        = string
  default     = "westeurope"
}

variable "checkpoints_container" {
  description = "Blob container name for Direct-to-WORM events."
  type        = string
  default     = "checkpoints"
}

variable "worm_immutability_days" {
  description = "Time-based retention policy in days (0 disables; 1-146000 enables WORM retention)."
  type        = number
  default     = 1

  validation {
    condition     = var.worm_immutability_days >= 0 && var.worm_immutability_days <= 146000
    error_message = "worm_immutability_days must be between 0 and 146000."
  }
}

variable "worm_immutability_state" {
  description = "Immutability policy state: 'Unlocked' (enforces WORM on blobs, policy can still be removed) or 'Locked' (irreversible until retention expires)."
  type        = string
  default     = "Unlocked"

  validation {
    condition     = contains(["Unlocked", "Locked"], var.worm_immutability_state)
    error_message = "worm_immutability_state must be 'Unlocked' or 'Locked'."
  }
}

variable "allowed_client_ips" {
  description = "Optional public IPv4 addresses/CIDRs allowed to access the Storage Account directly."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Optional tags applied to all WORM layer Azure resources."
  type        = map(string)
  default = {
    project = "dapr-ledger"
    purpose = "loadtest-direct-worm"
    layer   = "worm"
  }
}
