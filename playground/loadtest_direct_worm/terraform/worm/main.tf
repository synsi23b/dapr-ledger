resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

locals {
  name_prefix          = "${var.prefix}-${random_string.suffix.result}"
  storage_account_name = "${var.prefix}worm${random_string.suffix.result}"
}

resource "azurerm_resource_group" "worm" {
  name     = "rg-${local.name_prefix}-worm"
  location = var.location
  tags     = var.tags
}

# Keep the free VNet and delegated subnet in the WORM stack so storage network rules
# remain default_action = "Deny" even after the compute stack is destroyed.
resource "azurerm_virtual_network" "this" {
  name                = "vnet-${local.name_prefix}"
  location            = azurerm_resource_group.worm.location
  resource_group_name = azurerm_resource_group.worm.name
  address_space       = ["10.42.0.0/16"]
  tags                = var.tags
}

resource "azurerm_subnet" "aca" {
  name                 = "snet-aca"
  resource_group_name  = azurerm_resource_group.worm.name
  virtual_network_name = azurerm_virtual_network.this.name
  address_prefixes     = ["10.42.0.0/23"]
  service_endpoints    = ["Microsoft.Storage"]

  delegation {
    name = "Microsoft.App.environments"
    service_delegation {
      name    = "Microsoft.App/environments"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_storage_account" "worm" {
  name                              = local.storage_account_name
  resource_group_name               = azurerm_resource_group.worm.name
  location                          = azurerm_resource_group.worm.location
  account_tier                      = "Standard"
  account_replication_type          = "LRS"
  account_kind                      = "StorageV2"
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  shared_access_key_enabled         = false
  infrastructure_encryption_enabled = true
  tags                              = var.tags

  blob_properties {
    versioning_enabled = true
  }

  dynamic "immutability_policy" {
    for_each = var.worm_immutability_days > 0 ? [1] : []
    content {
      allow_protected_append_writes = false
      state                         = var.worm_immutability_state
      period_since_creation_in_days = var.worm_immutability_days
    }
  }
}

resource "azurerm_storage_container" "checkpoints" {
  name                  = var.checkpoints_container
  storage_account_id    = azurerm_storage_account.worm.id
  container_access_type = "private"
}

resource "azurerm_storage_account_network_rules" "worm" {
  storage_account_id         = azurerm_storage_account.worm.id
  default_action             = "Deny"
  bypass                     = ["AzureServices"]
  virtual_network_subnet_ids = [azurerm_subnet.aca.id]
  ip_rules                   = var.allowed_client_ips

  depends_on = [azurerm_storage_container.checkpoints]
}
