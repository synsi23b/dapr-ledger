data "terraform_remote_state" "worm" {
  count   = var.use_worm_remote_state ? 1 : 0
  backend = "local"

  config = {
    path = var.worm_state_path
  }
}

locals {
  name_prefix                = coalesce(var.name_prefix, try(data.terraform_remote_state.worm[0].outputs.name_prefix, null))
  location                   = coalesce(var.location, try(data.terraform_remote_state.worm[0].outputs.location, null))
  aca_subnet_id              = coalesce(var.aca_subnet_id, try(data.terraform_remote_state.worm[0].outputs.aca_subnet_id, null))
  storage_account_id         = coalesce(var.storage_account_id, try(data.terraform_remote_state.worm[0].outputs.storage_account_id, null))
  storage_account_name       = coalesce(var.storage_account_name, try(data.terraform_remote_state.worm[0].outputs.storage_account_name, null))
  storage_blob_endpoint      = coalesce(var.storage_blob_endpoint, try(data.terraform_remote_state.worm[0].outputs.storage_blob_endpoint, null))
  checkpoints_container_id   = coalesce(var.checkpoints_container_id, try(data.terraform_remote_state.worm[0].outputs.checkpoints_container_id, null))
  checkpoints_container_name = coalesce(var.checkpoints_container_name, try(data.terraform_remote_state.worm[0].outputs.checkpoints_container_name, null))
  ledger_ids_csv             = join(",", var.ledger_ids)
  use_acr_identity           = var.registry_server != null && var.acr_resource_id != null
  use_registry_secret        = var.registry_server != null && var.acr_resource_id == null && var.registry_username != null && var.registry_password != null
}

resource "azurerm_resource_group" "compute" {
  name     = "rg-${local.name_prefix}-compute"
  location = local.location
  tags     = var.tags
}

resource "azurerm_log_analytics_workspace" "this" {
  name                = "law-${local.name_prefix}"
  location            = azurerm_resource_group.compute.location
  resource_group_name = azurerm_resource_group.compute.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

resource "azurerm_container_app_environment" "this" {
  name                           = "cae-${local.name_prefix}"
  location                       = azurerm_resource_group.compute.location
  resource_group_name            = azurerm_resource_group.compute.name
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.this.id
  infrastructure_subnet_id       = local.aca_subnet_id
  internal_load_balancer_enabled = false
  tags                           = var.tags

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
}

resource "azurerm_user_assigned_identity" "writer" {
  name                = "id-${local.name_prefix}-writer"
  location            = azurerm_resource_group.compute.location
  resource_group_name = azurerm_resource_group.compute.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "verifier" {
  name                = "id-${local.name_prefix}-verifier"
  location            = azurerm_resource_group.compute.location
  resource_group_name = azurerm_resource_group.compute.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "dashboard" {
  name                = "id-${local.name_prefix}-dashboard"
  location            = azurerm_resource_group.compute.location
  resource_group_name = azurerm_resource_group.compute.name
  tags                = var.tags
}

# Writer replicas only need write/read access to the checkpoints container.
resource "azurerm_role_assignment" "writer_blob_contributor" {
  scope                = local.checkpoints_container_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.writer.principal_id
}

# Dashboard only needs read-only access to the checkpoints container for the WORM browser.
resource "azurerm_role_assignment" "dashboard_blob_reader" {
  scope                = local.checkpoints_container_id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.dashboard.principal_id
}

# Verifier job gets account-level read-only access so absent `incidents` probes return 404, not 403.
resource "azurerm_role_assignment" "verifier_blob_reader" {
  scope                = local.storage_account_id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.verifier.principal_id
}

resource "azurerm_role_assignment" "writer_acr_pull" {
  count                = local.use_acr_identity ? 1 : 0
  scope                = var.acr_resource_id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.writer.principal_id
}

resource "azurerm_role_assignment" "verifier_acr_pull" {
  count                = local.use_acr_identity ? 1 : 0
  scope                = var.acr_resource_id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.verifier.principal_id
}

resource "azurerm_role_assignment" "dashboard_acr_pull" {
  count                = local.use_acr_identity ? 1 : 0
  scope                = var.acr_resource_id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.dashboard.principal_id
}

resource "azurerm_container_app" "writer" {
  name                         = "ca-${local.name_prefix}-writers"
  container_app_environment_id = azurerm_container_app_environment.this.id
  resource_group_name          = azurerm_resource_group.compute.name
  revision_mode                = "Single"
  tags                         = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.writer.id]
  }

  secret {
    name  = "mongo-uri"
    value = var.mongo_uri
  }

  dynamic "secret" {
    for_each = local.use_registry_secret ? [1] : []
    content {
      name  = "registry-password"
      value = var.registry_password
    }
  }

  dynamic "registry" {
    for_each = var.registry_server != null ? [1] : []
    content {
      server               = var.registry_server
      identity             = local.use_acr_identity ? azurerm_user_assigned_identity.writer.id : null
      username             = local.use_registry_secret ? var.registry_username : null
      password_secret_name = local.use_registry_secret ? "registry-password" : null
    }
  }

  template {
    min_replicas = var.replica_count
    max_replicas = var.replica_count

    container {
      name    = "writer"
      image   = var.container_image
      cpu     = var.container_cpu
      memory  = var.container_memory
      command = ["python", "/app/loadtest/writer.py"]

      env {
        name  = "APP_ID"
        value = var.app_id
      }
      env {
        name  = "LOADTEST_LEDGER_IDS"
        value = local.ledger_ids_csv
      }
      env {
        name  = "LOADTEST_STREAMS_PER_LEDGER"
        value = tostring(var.streams_per_ledger)
      }
      env {
        name  = "LOADTEST_STREAM_PREFIX"
        value = var.stream_prefix
      }
      env {
        name  = "LOADTEST_STRESS_LEDGER_ID"
        value = var.stress_ledger_id
      }
      env {
        name  = "LOADTEST_STRESS_STREAM_KEY"
        value = var.stress_stream_key
      }
      env {
        name  = "LOADTEST_STRESS_RPS"
        value = tostring(var.stress_rps)
      }
      env {
        name  = "LOADTEST_STRESS_MAX_RETRIES"
        value = tostring(var.stress_max_retries)
      }
      env {
        name  = "LOADTEST_STATS_LEDGER_ID"
        value = var.stats_ledger_id
      }
      env {
        name  = "LOADTEST_STATS_INTERVAL_SECONDS"
        value = tostring(var.stats_interval_seconds)
      }
      env {
        name  = "LOADTEST_BASELINE_WRITES"
        value = tostring(var.baseline_writes)
      }
      env {
        name  = "LOADTEST_DURATION_SECONDS"
        value = tostring(var.duration_seconds)
      }
      env {
        name        = "MONGO_URI"
        secret_name = "mongo-uri"
      }
      env {
        name  = "MONGO_DB"
        value = var.mongo_db
      }
      env {
        name  = "MONGO_MAX_POOL_SIZE"
        value = tostring(var.mongo_max_pool_size)
      }
      env {
        name  = "MONGO_AUTO_CREATE_INDEXES"
        value = "true"
      }
      env {
        name  = "AZURE_STORAGE_ACCOUNT_URL"
        value = local.storage_blob_endpoint
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.writer.client_id
      }
      env {
        name  = "CHECKPOINTS_CONTAINER"
        value = local.checkpoints_container_name
      }
      env {
        name  = "AZURE_ENSURE_CONTAINER"
        value = "false"
      }
      env {
        name  = "LOADTEST_REPLICA_RPS"
        value = tostring(var.replica_rps)
      }
      env {
        name  = "LOADTEST_CONCURRENCY"
        value = tostring(var.writer_concurrency)
      }
      env {
        name  = "LOADTEST_MAX_CONFLICT_RETRIES"
        value = tostring(var.max_conflict_retries)
      }
      env {
        name  = "LOADTEST_OUTBOX_INTERVAL_SECONDS"
        value = tostring(var.outbox_interval_seconds)
      }
      env {
        name  = "LOADTEST_OUTBOX_LEASE_TTL_SECONDS"
        value = tostring(var.outbox_lease_ttl_seconds)
      }
    }
  }

  depends_on = [azurerm_role_assignment.writer_blob_contributor]
}

resource "azurerm_container_app" "dashboard" {
  name                         = "ca-${local.name_prefix}-dashboard"
  container_app_environment_id = azurerm_container_app_environment.this.id
  resource_group_name          = azurerm_resource_group.compute.name
  revision_mode                = "Single"
  tags                         = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.dashboard.id]
  }

  secret {
    name  = "mongo-uri"
    value = var.mongo_uri
  }

  dynamic "secret" {
    for_each = local.use_registry_secret ? [1] : []
    content {
      name  = "registry-password"
      value = var.registry_password
    }
  }

  dynamic "registry" {
    for_each = var.registry_server != null ? [1] : []
    content {
      server               = var.registry_server
      identity             = local.use_acr_identity ? azurerm_user_assigned_identity.dashboard.id : null
      username             = local.use_registry_secret ? var.registry_username : null
      password_secret_name = local.use_registry_secret ? "registry-password" : null
    }
  }

  ingress {
    external_enabled           = var.dashboard_external_enabled
    allow_insecure_connections = false
    target_port                = 8000
    transport                  = "auto"

    dynamic "ip_security_restriction" {
      for_each = var.dashboard_allowed_cidrs
      content {
        name             = "allow-${ip_security_restriction.key}"
        action           = "Allow"
        ip_address_range = ip_security_restriction.value
      }
    }

    traffic_weight {
      percentage      = 100
      latest_revision = true
    }
  }

  template {
    min_replicas = 1
    max_replicas = 1

    container {
      name    = "dashboard"
      image   = var.container_image
      cpu     = var.dashboard_cpu
      memory  = var.dashboard_memory
      command = ["python", "/app/loadtest/dashboard_app.py"]

      env {
        name  = "APP_ID"
        value = var.app_id
      }
      env {
        name  = "LOADTEST_LEDGER_IDS"
        value = local.ledger_ids_csv
      }
      env {
        name  = "LOADTEST_STREAMS_PER_LEDGER"
        value = tostring(var.streams_per_ledger)
      }
      env {
        name  = "LOADTEST_STREAM_PREFIX"
        value = var.stream_prefix
      }
      env {
        name  = "LOADTEST_STRESS_LEDGER_ID"
        value = var.stress_ledger_id
      }
      env {
        name  = "LOADTEST_STRESS_STREAM_KEY"
        value = var.stress_stream_key
      }
      env {
        name  = "LOADTEST_STATS_LEDGER_ID"
        value = var.stats_ledger_id
      }
      env {
        name  = "LOADTEST_STATS_INTERVAL_SECONDS"
        value = tostring(var.stats_interval_seconds)
      }
      env {
        name  = "LOADTEST_DURATION_SECONDS"
        value = tostring(var.duration_seconds)
      }
      env {
        name        = "MONGO_URI"
        secret_name = "mongo-uri"
      }
      env {
        name  = "MONGO_DB"
        value = var.mongo_db
      }
      env {
        name  = "MONGO_MAX_POOL_SIZE"
        value = tostring(var.mongo_max_pool_size)
      }
      env {
        name  = "AZURE_STORAGE_ACCOUNT_URL"
        value = local.storage_blob_endpoint
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.dashboard.client_id
      }
      env {
        name  = "CHECKPOINTS_CONTAINER"
        value = local.checkpoints_container_name
      }
      env {
        name  = "PORT"
        value = "8000"
      }

      liveness_probe {
        transport               = "HTTP"
        port                    = 8000
        path                    = "/health"
        initial_delay           = 10
        interval_seconds        = 30
        failure_count_threshold = 3
      }

      readiness_probe {
        transport               = "HTTP"
        port                    = 8000
        path                    = "/health"
        interval_seconds        = 15
        failure_count_threshold = 3
      }
    }
  }

  depends_on = [azurerm_role_assignment.dashboard_blob_reader]
}

resource "azurerm_container_app_job" "verify" {
  name                         = "caj-${local.name_prefix}-verify"
  location                     = azurerm_resource_group.compute.location
  resource_group_name          = azurerm_resource_group.compute.name
  container_app_environment_id = azurerm_container_app_environment.this.id
  replica_timeout_in_seconds   = 300
  replica_retry_limit          = 0
  tags                         = var.tags

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.verifier.id]
  }

  secret {
    name  = "mongo-uri"
    value = var.mongo_uri
  }

  dynamic "secret" {
    for_each = local.use_registry_secret ? [1] : []
    content {
      name  = "registry-password"
      value = var.registry_password
    }
  }

  dynamic "registry" {
    for_each = var.registry_server != null ? [1] : []
    content {
      server               = var.registry_server
      identity             = local.use_acr_identity ? azurerm_user_assigned_identity.verifier.id : null
      username             = local.use_registry_secret ? var.registry_username : null
      password_secret_name = local.use_registry_secret ? "registry-password" : null
    }
  }

  template {
    container {
      name    = "verify"
      image   = var.container_image
      cpu     = 0.5
      memory  = "1Gi"
      command = ["python", "/app/loadtest/check_gaps.py", "--wait", "30"]

      env {
        name  = "APP_ID"
        value = var.app_id
      }
      env {
        name  = "LOADTEST_LEDGER_IDS"
        value = local.ledger_ids_csv
      }
      env {
        name  = "LOADTEST_STRESS_LEDGER_ID"
        value = var.stress_ledger_id
      }
      env {
        name  = "LOADTEST_STATS_LEDGER_ID"
        value = var.stats_ledger_id
      }
      env {
        name        = "MONGO_URI"
        secret_name = "mongo-uri"
      }
      env {
        name  = "MONGO_DB"
        value = var.mongo_db
      }
      env {
        name  = "AZURE_STORAGE_ACCOUNT_URL"
        value = local.storage_blob_endpoint
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.verifier.client_id
      }
      env {
        name  = "CHECKPOINTS_CONTAINER"
        value = local.checkpoints_container_name
      }
    }
  }

  depends_on = [azurerm_role_assignment.verifier_blob_reader]
}
