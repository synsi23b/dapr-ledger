output "dashboard_url" {
  description = "HTTPS URL of the single read-only dashboard Container App."
  value       = "https://${azurerm_container_app.dashboard.ingress[0].fqdn}"
}

output "resource_group_name" {
  description = "Azure Resource Group name."
  value       = azurerm_resource_group.this.name
}

output "storage_account_name" {
  description = "Azure Storage Account name backing Direct-to-WORM blobs."
  value       = azurerm_storage_account.worm.name
}

output "storage_blob_endpoint" {
  description = "Primary Blob endpoint URL."
  value       = azurerm_storage_account.worm.primary_blob_endpoint
}

output "checkpoints_container" {
  description = "Blob container name."
  value       = azurerm_storage_container.checkpoints.name
}

output "writer_app_name" {
  description = "Azure Container App name for the competing writer replicas."
  value       = azurerm_container_app.writer.name
}

output "dashboard_app_name" {
  description = "Azure Container App name for the single dashboard and read-only WORM browser."
  value       = azurerm_container_app.dashboard.name
}

output "verify_job_name" {
  description = "Manual-trigger Azure Container App Job running check_gaps.py."
  value       = azurerm_container_app_job.verify.name
}

output "verify_job_start_command" {
  description = "Azure CLI command to run the Direct-to-WORM gap checker in Azure."
  value       = "az containerapp job start --name ${azurerm_container_app_job.verify.name} --resource-group ${azurerm_resource_group.this.name}"
}
