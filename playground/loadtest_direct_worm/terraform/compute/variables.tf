variable "use_worm_remote_state" {
  description = "Read WORM storage and VNet outputs from ../worm/terraform.tfstate automatically."
  type        = bool
  default     = true
}

variable "worm_state_path" {
  description = "Local state path for the WORM Terraform stack when use_worm_remote_state is true."
  type        = string
  default     = "../worm/terraform.tfstate"
}

variable "name_prefix" {
  description = "Optional override for the WORM stack name_prefix output."
  type        = string
  default     = null
}

variable "location" {
  description = "Optional override for the WORM stack location output."
  type        = string
  default     = null
}

variable "aca_subnet_id" {
  description = "Optional override for the WORM stack aca_subnet_id output."
  type        = string
  default     = null
}

variable "storage_account_id" {
  description = "Optional override for the WORM stack storage_account_id output."
  type        = string
  default     = null
}

variable "storage_account_name" {
  description = "Optional override for the WORM stack storage_account_name output."
  type        = string
  default     = null
}

variable "storage_blob_endpoint" {
  description = "Optional override for the WORM stack storage_blob_endpoint output."
  type        = string
  default     = null
}

variable "checkpoints_container_id" {
  description = "Optional override for the WORM stack checkpoints_container_id output."
  type        = string
  default     = null
}

variable "checkpoints_container_name" {
  description = "Optional override for the WORM stack checkpoints_container_name output."
  type        = string
  default     = null
}

variable "mongo_uri" {
  description = "MongoDB connection string (for example MongoDB Atlas M0 free-tier mongodb+srv:// URI)."
  type        = string
  sensitive   = true
}

variable "mongo_db" {
  description = "MongoDB database name."
  type        = string
  default     = "dapr_ledger_direct_worm"
}

variable "mongo_max_pool_size" {
  description = "PyMongo connection pool size per container (keep small for MongoDB Atlas M0 free tier)."
  type        = number
  default     = 5
}

variable "container_image" {
  description = "Container image built from playground/loadtest_direct_worm/Dockerfile."
  type        = string
}

variable "registry_server" {
  description = "Optional private container registry server (for example myacr.azurecr.io)."
  type        = string
  default     = null
}

variable "acr_resource_id" {
  description = "Optional Azure Container Registry resource ID to grant AcrPull to the managed identities."
  type        = string
  default     = null
}

variable "registry_username" {
  description = "Optional container registry username (only used when acr_resource_id is null)."
  type        = string
  default     = null
}

variable "registry_password" {
  description = "Optional container registry password or token (only used when acr_resource_id is null)."
  type        = string
  default     = null
  sensitive   = true
}

variable "app_id" {
  description = "dapr-ledger app_id written to entries and WORM blob paths."
  type        = string
  default     = "direct-worm-loadtest"
}

variable "ledger_ids" {
  description = "Ledger IDs to compete on."
  type        = list(string)
  default     = ["ledger_alpha", "ledger_beta"]
}

variable "streams_per_ledger" {
  description = "Number of stream keys per ledger."
  type        = number
  default     = 20
}

variable "stream_prefix" {
  description = "Prefix for stream keys (stream-01 .. stream-20)."
  type        = string
  default     = "stream-"
}

variable "stress_ledger_id" {
  description = "Single-stream max-contention stress ledger ID."
  type        = string
  default     = "stress_ledger"
}

variable "stress_stream_key" {
  description = "Single stream key hammered concurrently by all replicas."
  type        = string
  default     = "hot-stream"
}

variable "stress_rps" {
  description = "Target write rate (requests/sec) per replica on the single stress stream (0 disables)."
  type        = number
  default     = 2.0
}

variable "stress_max_retries" {
  description = "Retries on ConcurrentWriteError for the single stress stream."
  type        = number
  default     = 8
}

variable "stats_ledger_id" {
  description = "Uncontended per-replica stats ledger ID (stream key is the replica name)."
  type        = string
  default     = "latencystats"
}

variable "stats_interval_seconds" {
  description = "Interval in seconds between periodic stats snapshots per replica."
  type        = number
  default     = 10.0
}

variable "baseline_writes" {
  description = "Sequential uncontended baseline writes executed by each replica on startup."
  type        = number
  default     = 5
}

variable "dashboard_cpu" {
  description = "vCPU allocated to the single dashboard container."
  type        = number
  default     = 0.25
}

variable "dashboard_memory" {
  description = "Memory allocated to the single dashboard container."
  type        = string
  default     = "0.5Gi"
}

variable "dashboard_external_enabled" {
  description = "Expose the unauthenticated load-test dashboard publicly when true (opt-in)."
  type        = bool
  default     = false
}

variable "dashboard_allowed_cidrs" {
  description = "CIDR allowlist applied to dashboard ingress via ip_security_restriction."
  type        = list(string)
  default     = []
}

variable "replica_count" {
  description = "Number of competing Container App replicas."
  type        = number
  default     = 5
}

variable "duration_seconds" {
  description = "Stop writing and drain outbox after this many seconds (0 runs indefinitely); writers stay idle while the dashboard remains up."
  type        = number
  default     = 600
}

variable "replica_rps" {
  description = "Target write rate (requests/sec) per replica."
  type        = number
  default     = 5.0
}

variable "writer_concurrency" {
  description = "Number of concurrent writer loops inside each replica."
  type        = number
  default     = 4
}

variable "max_conflict_retries" {
  description = "Retries per write attempt on ConcurrentWriteError."
  type        = number
  default     = 0
}

variable "outbox_interval_seconds" {
  description = "Background outbox sweep interval in seconds."
  type        = number
  default     = 1.0
}

variable "outbox_lease_ttl_seconds" {
  description = "Per-stream outbox lease TTL in seconds."
  type        = number
  default     = 15.0
}

variable "container_cpu" {
  description = "vCPU allocated to each replica container."
  type        = number
  default     = 0.5
}

variable "container_memory" {
  description = "Memory allocated to each replica container."
  type        = string
  default     = "1Gi"
}

variable "tags" {
  description = "Optional tags applied to all compute layer Azure resources."
  type        = map(string)
  default = {
    project = "dapr-ledger"
    purpose = "loadtest-direct-worm"
    layer   = "compute"
  }
}
