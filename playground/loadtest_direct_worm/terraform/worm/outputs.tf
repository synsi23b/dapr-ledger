output "name_prefix" {
  description = "Shared name prefix generated for the WORM and compute stacks."
  value       = local.name_prefix
}

output "location" {
  description = "Azure region of the WORM storage account and shared VNet."
  value       = azurerm_resource_group.worm.location
}

output "worm_resource_group_name" {
  description = "Azure Resource Group name containing the WORM storage account and VNet."
  value       = azurerm_resource_group.worm.name
}

output "vnet_id" {
  description = "Shared VNet resource ID."
  value       = azurerm_virtual_network.this.id
}

output "aca_subnet_id" {
  description = "Delegated subnet ID for the Azure Container Apps Environment."
  value       = azurerm_subnet.aca.id
}

output "storage_account_id" {
  description = "Azure Storage Account resource ID."
  value       = azurerm_storage_account.worm.id
}

output "storage_account_name" {
  description = "Azure Storage Account name backing Direct-to-WORM blobs."
  value       = azurerm_storage_account.worm.name
}

output "storage_blob_endpoint" {
  description = "Primary Blob endpoint URL."
  value       = azurerm_storage_account.worm.primary_blob_endpoint
}

output "checkpoints_container_id" {
  description = "Blob container resource ID."
  value       = azurerm_storage_container.checkpoints.id
}

output "checkpoints_container_name" {
  description = "Blob container name."
  value       = azurerm_storage_container.checkpoints.name
}

output "worm_immutability_days" {
  description = "Configured WORM time-based retention period in days."
  value       = var.worm_immutability_days
}

output "worm_immutability_state" {
  description = "Configured WORM immutability policy state."
  value       = var.worm_immutability_state
}
