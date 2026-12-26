#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Parse CLI flags before sourcing lib.sh so --runtime can set CONTAINER_RUNTIME.
SHOW_HELP=0
LIST_ONLY=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      SHOW_HELP=1
      shift
      ;;
    --list)
      LIST_ONLY=1
      shift
      ;;
    --runtime)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --runtime requires an argument (docker or podman)" >&2
        exit 2
      fi
      export CONTAINER_RUNTIME="$2"
      shift 2
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

usage() {
  cat <<'EOF'
Usage: ./wizard.sh [OPTIONS]

Interactive wizard for the dapr-ledger Failure Modes playground.
Starts the per-fault Compose stack, injects a fault from the operations manual,
shows how to inspect it, outlines the remediation steps, and executes them
after confirmation.

Options:
  --list              List all 9 failure modes and exit
  --runtime RUNTIME   Force container runtime (docker or podman)
  -h, --help          Show this help message
EOF
}

if [ "${SHOW_HELP}" -eq 1 ]; then
  usage
  exit 0
fi

# Indexed metadata (bash 3.2 compatible; index 1..9)
fm_dir_for() {
  case "$1" in
    1) echo "fm1-unauthenticated-message" ;;
    2) echo "fm2-message-bus-gap" ;;
    3) echo "fm3-unhalted-rollback" ;;
    4) echo "fm4-halted-rollback" ;;
    5) echo "fm5-fork-detected" ;;
    6) echo "fm6-edited-row" ;;
    7) echo "fm7-false-positive-config" ;;
    8) echo "fm8-receiver-offline" ;;
    9) echo "fm9-cursors-vs-worm" ;;
    *) return 1 ;;
  esac
}

fm_title_for() {
  case "$1" in
    1) echo "Failure mode 1: Unauthenticated or forged message on the message bus" ;;
    2) echo "Failure mode 2: Message bus delay or lost messages between producer and receiver" ;;
    3) echo "Failure mode 3: Recent rows deleted from the producer database before WORM halts" ;;
    4) echo "Failure mode 4: Deleted database rows locked by the receiver (rollback_detected halt)" ;;
    5) echo "Failure mode 5: Two different entries exist for the same version (fork_detected)" ;;
    6) echo "Failure mode 6: Existing database row edited in place (LedgerTamperedError / prev_hash_mismatch)" ;;
    7) echo "Failure mode 7: False tamper alarm after key rotation or data-model change" ;;
    8) echo "Failure mode 8: Receiver offline or WORM storage temporarily unreachable" ;;
    9) echo "Failure mode 9: Receiver cursor cache lost or WORM storage altered" ;;
    *) return 1 ;;
  esac
}

fm_ports_for() {
  case "$1" in
    1) echo "receiver 127.0.0.1:8201, dapr 127.0.0.1:3601" ;;
    2) echo "receiver 127.0.0.1:8202, dapr 127.0.0.1:3602" ;;
    3) echo "receiver 127.0.0.1:8203, dapr 127.0.0.1:3603" ;;
    4) echo "receiver 127.0.0.1:8204, dapr 127.0.0.1:3604" ;;
    5) echo "receiver 127.0.0.1:8205, dapr 127.0.0.1:3605" ;;
    6) echo "receiver 127.0.0.1:8206, dapr 127.0.0.1:3606" ;;
    7) echo "receiver 127.0.0.1:8207, dapr 127.0.0.1:3607" ;;
    8) echo "receiver 127.0.0.1:8208, dapr 127.0.0.1:3608" ;;
    9) echo "receiver 127.0.0.1:8209, dapr 127.0.0.1:3609" ;;
    *) return 1 ;;
  esac
}

list_modes() {
  local idx
  echo "Available Failure Modes (from docs/operations-and-failure-modes.md):"
  for idx in 1 2 3 4 5 6 7 8 9; do
    printf '  [%d] %s\n' "${idx}" "$(fm_title_for "${idx}")"
    printf '      dir: %s (%s)\n' "$(fm_dir_for "${idx}")" "$(fm_ports_for "${idx}")"
  done
}

if [ "${LIST_ONLY}" -eq 1 ]; then
  list_modes
  exit 0
fi

# shellcheck source=common/lib.sh
. "${SCRIPT_DIR}/common/lib.sh"

show_fault_summary() {
  local fm="$1"
  local variant="${2:-}"
  case "${fm}" in
    1)
      echo "Seeds 'orders-fm1' (v1..v2), sends forged Pub/Sub attacks (bad-signature, spoof-app,"
      echo "malformed 8KB), and appends v3 with a rotated key 'producer-v2.pem' before updating allowlist.json."
      ;;
    2)
      echo "Seeds 'orders-fm2' (v1..v2), drops v3 & v4 in transit with an empty outbox, then delivers v5"
      echo "out-of-order so CheckpointReceiver logs a non-halting version_gap_timeout."
      ;;
    3)
      echo "Seeds 'orders-fm3' (v1..v4), deletes v3..v4 from producer DB WITHOUT sending a head"
      echo "attestation, and shows reconcile-gate blocking pod startup (rollback_detected)."
      ;;
    4)
      echo "Seeds 'orders-fm4' (v1..v3), waits > ATTESTATION_CLOCK_SKEW_SECONDS, rolls back DB to v1"
      echo "and sends a Head Attestation so CheckpointReceiver permanently halts 'orders-fm4'."
      ;;
    5)
      echo "Seeds 'alice-fm5' (v1..v3), rolls back DB to v2 and appends a conflicting signed v3,"
      echo "triggering a permanent fork_detected halt in WORM."
      ;;
    6)
      echo "Seeds 'orders-fm6' (v1..v3) and 'healthy-fm6' (v1), then mutates v2 directly in Redis"
      echo "state store without re-signing so safe verify fails with LedgerTamperedError."
      ;;
    7)
      echo "Seeds 'orders-fm7' (OrderV1 + producer.pem), rotates key cleanly in allowlist, then"
      echo "restarts producer with single-key resolver + strict OrderV2Strict (false alarms, clean WORM)."
      ;;
    8)
      echo "Seeds 'orders-fm8' (v1), locks WORM storage directory (chmod 000) so /readyz returns 503,"
      echo "then appends v2..v4 to prove producer writes succeed while receiver returns RETRY."
      ;;
    9)
      if [ "${variant}" = "worm-altered" ]; then
        echo "Seeds 'orders-fm9' (v1..v3) in gen1, then mutates gen1/checkpoints.jsonl in place"
        echo "(simulating missing write-once retention lock) so offline verify-worm fails."
      else
        echo "Seeds 'orders-fm9' (v1..v3) in gen1, then wipes gen1/cursors AND flushes producer DB"
        echo "while leaving gen1/checkpoints.jsonl intact."
      fi
      ;;
  esac
}

show_inspect_hints() {
  local fm="$1"
  local dir="$2"
  local variant="${3:-}"
  echo "Run these commands from '${dir}/' to inspect the fault:"
  case "${fm}" in
    1)
      echo "  ${FM_RUNTIME} compose run --rm cli receiver incidents --limit 10"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver cursor --stream orders-fm1"
      echo "  ${FM_RUNTIME} compose run --rm cli read --stream orders-fm1 --history --unverified"
      ;;
    2)
      echo "  ${FM_RUNTIME} compose run --rm cli receiver metrics"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver incidents --limit 5"
      echo "  ${FM_RUNTIME} compose run --rm cli reconcile --stream orders-fm2"
      ;;
    3)
      echo "  ${FM_RUNTIME} compose run --rm cli receiver cursor --stream orders-fm3"
      echo "  ${FM_RUNTIME} compose run --rm cli reconcile --stream orders-fm3"
      echo "  ${FM_RUNTIME} compose run --rm -e RECONCILE_MODE=verify reconcile-gate"
      ;;
    4)
      echo "  ${FM_RUNTIME} compose run --rm cli receiver cursor --stream orders-fm4"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver incidents --limit 5"
      echo "  ${FM_RUNTIME} compose run --rm cli reconcile --stream orders-fm4"
      ;;
    5)
      echo "  ${FM_RUNTIME} compose run --rm cli receiver cursor --stream alice-fm5"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver incidents --limit 5"
      echo "  ${FM_RUNTIME} compose run --rm cli reconcile --stream alice-fm5"
      ;;
    6)
      echo "  ${FM_RUNTIME} compose run --rm cli verify --stream orders-fm6"
      echo "  ${FM_RUNTIME} compose run --rm cli verify --stream healthy-fm6"
      echo "  ${FM_RUNTIME} compose run --rm cli reconcile --stream orders-fm6"
      ;;
    7)
      echo "  ${FM_RUNTIME} compose run --rm lab python /app/producer_fm7.py --check-once --stream orders-fm7"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver incidents --limit 5"
      echo "  ${FM_RUNTIME} compose run --rm cli receiver cursor --stream orders-fm7"
      ;;
    8)
      echo "  ${FM_RUNTIME} compose run --rm lab python /app/lab_helper.py check-readyz --url http://checkpoint-receiver:8000"
      echo "  ${FM_RUNTIME} compose logs --tail=15 checkpoint-receiver"
      echo "  ${FM_RUNTIME} compose run --rm cli read --stream orders-fm8 --history"
      ;;
    9)
      echo "  ${FM_RUNTIME} compose run --rm cli verify-worm --jsonl /data/checkpoint-store/gen1/checkpoints.jsonl --public-key /data/public-keys"
      if [ "${variant}" = "cursor-loss" ]; then
        echo "  ${FM_RUNTIME} compose run --rm cli receiver checkpoints"
        echo "  ${FM_RUNTIME} compose run --rm cli read --stream orders-fm9"
      fi
      ;;
  esac
}

run_live_inspect() {
  local fm="$1"
  local compose_file="$2"
  case "${fm}" in
    1)
      fm_run_cli "${compose_file}" receiver incidents --limit 10 || true
      fm_run_cli "${compose_file}" receiver cursor --stream orders-fm1 || true
      ;;
    2)
      fm_run_cli "${compose_file}" receiver metrics || true
      fm_run_cli "${compose_file}" reconcile --stream orders-fm2 || true
      ;;
    3)
      fm_run_cli "${compose_file}" receiver cursor --stream orders-fm3 || true
      fm_run_cli "${compose_file}" reconcile --stream orders-fm3 || true
      ;;
    4)
      fm_run_cli "${compose_file}" receiver cursor --stream orders-fm4 || true
      fm_run_cli "${compose_file}" reconcile --stream orders-fm4 || true
      ;;
    5)
      fm_run_cli "${compose_file}" receiver cursor --stream alice-fm5 || true
      fm_run_cli "${compose_file}" reconcile --stream alice-fm5 || true
      ;;
    6)
      fm_run_cli "${compose_file}" verify --stream orders-fm6 || true
      fm_run_cli "${compose_file}" verify --stream healthy-fm6 || true
      fm_run_cli "${compose_file}" reconcile --stream orders-fm6 || true
      ;;
    7)
      fm_run_lab "${compose_file}" python /app/producer_fm7.py --check-once --stream orders-fm7 || true
      fm_run_cli "${compose_file}" receiver incidents --limit 5 || true
      ;;
    8)
      fm_run_lab "${compose_file}" python /app/lab_helper.py check-readyz --url http://checkpoint-receiver:8000 || true
      fm_compose "${compose_file}" logs --tail=15 checkpoint-receiver || true
      ;;
    9)
      fm_run_cli "${compose_file}" verify-worm \
        --jsonl /data/checkpoint-store/gen1/checkpoints.jsonl \
        --public-key /data/public-keys || true
      fm_run_cli "${compose_file}" receiver checkpoints || true
      ;;
  esac
}

show_fix_outline() {
  local fm="$1"
  local variant="${2:-}"
  echo "Planned remediation steps (from docs/operations-and-failure-modes.md):"
  case "${fm}" in
    1)
      echo "  1. Add the rotated key_id (producer-v2.pem) to allowlist.json while keeping historical keys."
      echo "  2. Wait 3s for CheckpointReceiver allowlist hot-reload."
      echo "  3. Run reconcile-gate (RECONCILE_MODE=verify) to re-publish unsent v3."
      echo "  4. Remind operator to audit Dapr Pub/Sub ACLs and APP_API_TOKEN for forged traffic."
      ;;
    2)
      echo "  1. Verify CheckpointReceiver /readyz is reachable (HTTP 200)."
      echo "  2. Check outbox with retry-unpublished (empty because broker lost acked messages)."
      echo "  3. Run reconcile-gate (RECONCILE_MODE=verify) to re-publish missing v3..v5."
      ;;
    3)
      echo "  1. Scale producer pods to zero."
      echo "  2. Confirm primary DB connectivity."
      echo "  3. Run reconcile-gate with RECONCILE_MODE=restore to hydrate v3..v4 from WORM."
      echo "  4. Switch back to RECONCILE_MODE=verify and restart producer pods."
      ;;
    4)
      echo "  1. Run forensic reconcile diff on halted 'orders-fm4'."
      echo "  2. Run Reconciler.inspect() + cutover() ('orders-fm4' -> 'orders-fm4-v2') anchored to WORM v3."
      echo "  3. Append a new entry on 'orders-fm4-v2' to confirm writes resume."
      ;;
    5)
      echo "  1. Remind operator to stop any duplicate deployment sharing signing keys."
      echo "  2. Run forensic reconcile diff on 'alice-fm5' (preserving halted fork evidence)."
      echo "  3. Run Reconciler.inspect() + cutover() ('alice-fm5' -> 'alice-fm5-v2') anchored to WORM v3."
      echo "  4. Append compensating entry on 'alice-fm5-v2' and verify chain."
      ;;
    6)
      echo "  1. Remind operator to revoke UPDATE/DELETE permissions on ledger tables."
      echo "  2. Diff producer DB vs WORM to pinpoint tampered v2 payload."
      echo "  3. Scale producer to zero, flush corrupted redis-state, restore from WORM, and restart."
      ;;
    7)
      echo "  1. Configure LocalPemKeyResolver (multi-key directory) and OrderV2Compat (optional currency)."
      echo "  2. Redeploy producer WITHOUT wiping DB or cutting over streams."
      echo "  3. Verify historical v1..v2 entries pass and append v3 with rotated key + v2 schema."
      ;;
    8)
      echo "  1. Inspect CheckpointReceiver logs for storage errors."
      echo "  2. Restore WORM directory permissions (chmod 700) until /readyz returns HTTP 200."
      echo "  3. Drain backlog and verify checkpoints_written_total catches up to v4."
      ;;
    9)
      if [ "${variant}" = "worm-altered" ]; then
        echo "  1. Run offline verify-worm on gen1/checkpoints.jsonl (fails -> real WORM corruption)."
        echo "  2. Stop producer, set expected_start_versions='any' in allowlist.json, prepare gen2."
        echo "  3. Rotate checkpoint-receiver + checkpoint-dapr to gen2, restart producer, verify gen2."
      else
        echo "  1. Run offline verify-worm on gen1/checkpoints.jsonl (passes -> harmless cursor loss)."
        echo "  2. Stop producer and restore DB with WORM_SOURCE=jsonl + RECONCILE_MODE=restore."
        echo "  3. Restart producer and append v4 so CheckpointReceiver rebuilds cursors."
      fi
      ;;
  esac
}

show_running_stacks() {
  local idx dir cf
  fm_step "Running failure-mode Compose stacks"
  local any=0
  for idx in 1 2 3 4 5 6 7 8 9; do
    dir="$(fm_dir_for "${idx}")"
    cf="${SCRIPT_DIR}/${dir}/docker-compose.yml"
    if fm_stack_running "${cf}"; then
      any=1
      printf '  [FM%d] %s (%s)\n' "${idx}" "${dir}" "$(fm_ports_for "${idx}")"
    fi
  done
  if [ "${any}" -eq 0 ]; then
    fm_info "No failure-mode stacks are currently running."
  fi
}

teardown_stacks() {
  local target
  printf 'Enter FM number (1-9) to tear down, or "all" [all]: '
  read -r target
  target="${target:-all}"
  if [ "${target}" = "all" ]; then
    local idx dir cf
    for idx in 1 2 3 4 5 6 7 8 9; do
      dir="$(fm_dir_for "${idx}")"
      cf="${SCRIPT_DIR}/${dir}/docker-compose.yml"
      if fm_stack_running "${cf}"; then
        fm_step "Tearing down FM${idx} (${dir})"
        fm_compose "${cf}" down -v --remove-orphans
      fi
    done
    fm_ok "All running failure-mode stacks torn down."
    return 0
  fi
  case "${target}" in
    [1-9])
      local dir cf
      dir="$(fm_dir_for "${target}")"
      cf="${SCRIPT_DIR}/${dir}/docker-compose.yml"
      fm_step "Tearing down FM${target} (${dir})"
      fm_compose "${cf}" down -v --remove-orphans
      fm_ok "FM${target} torn down."
      ;;
    *)
      fm_warn "Invalid selection: ${target}"
      ;;
  esac
}

run_scenario() {
  local fm="$1"
  local dir title ports compose_file variant=""
  dir="$(fm_dir_for "${fm}")"
  title="$(fm_title_for "${fm}")"
  ports="$(fm_ports_for "${fm}")"
  compose_file="${SCRIPT_DIR}/${dir}/docker-compose.yml"

  fm_step "${title}"
  fm_info "Directory : ${dir}"
  fm_info "Host ports: ${ports}"

  if [ "${fm}" -eq 9 ]; then
    echo ""
    echo "Select FM9 variant:"
    echo "  [1] Cursor cache + DB lost (WORM JSONL intact -> restore & rebuild cursors)"
    echo "  [2] WORM storage altered (verify-worm fails -> rotate to WORM generation 2)"
    printf 'Choice [1]: '
    read -r vchoice
    if [ "${vchoice:-1}" = "2" ]; then
      variant="worm-altered"
    else
      variant="cursor-loss"
    fi
  fi

  echo ""
  if fm_stack_running "${compose_file}"; then
    printf 'Stack is already running. Start [f]resh (down -v && up) or [r]euse running? [f/R]: '
    read -r start_ans
    if [ "${start_ans:-r}" = "f" ] || [ "${start_ans:-r}" = "F" ]; then
      fm_step "Resetting stack for FM${fm}"
      fm_compose "${compose_file}" down -v --remove-orphans
      fm_compose "${compose_file}" up --build -d
    fi
  else
    printf 'Start infrastructure for FM%d now? [Y/n]: ' "${fm}"
    read -r start_ans
    if [ "${start_ans:-y}" = "n" ] || [ "${start_ans:-y}" = "N" ]; then
      fm_info "Cancelled before starting infrastructure."
      return 0
    fi
    fm_compose "${compose_file}" up --build -d
  fi

  fm_wait_receiver_ready "${compose_file}" 40
  fm_ok "Infrastructure ready."

  echo ""
  fm_step "Next: Inject fault"
  show_fault_summary "${fm}" "${variant}"
  printf '\nPress [Enter] to inject the fault (or "b" to go back): '
  read -r fault_ans
  if [ "${fault_ans:-}" = "b" ] || [ "${fault_ans:-}" = "B" ]; then
    return 0
  fi

  if [ "${fm}" -eq 9 ]; then
    "${SCRIPT_DIR}/${dir}/create_fault.sh" "${variant}"
  else
    "${SCRIPT_DIR}/${dir}/create_fault.sh"
  fi

  while true; do
    echo ""
    fm_step "How to inspect this fault"
    show_inspect_hints "${fm}" "${dir}" "${variant}"
    printf '\nPress [i] to run live inspection here, or [Enter] to view remediation plan: '
    read -r insp_ans
    if [ "${insp_ans:-}" = "i" ] || [ "${insp_ans:-}" = "I" ]; then
      run_live_inspect "${fm}" "${compose_file}"
    else
      break
    fi
  done

  echo ""
  fm_step "Remediation outline"
  show_fix_outline "${fm}" "${variant}"
  printf '\nCarry out these remediation steps now (fix_fault.sh)? [y/N]: '
  read -r fix_ans
  if [ "${fix_ans:-n}" = "y" ] || [ "${fix_ans:-n}" = "Y" ] || [ "${fix_ans:-n}" = "yes" ]; then
    "${SCRIPT_DIR}/${dir}/fix_fault.sh"
  else
    fm_info "Skipped automatic remediation. You can run ./${dir}/fix_fault.sh manually anytime."
  fi

  echo ""
  printf 'Tear down FM%d stack now (compose down -v)? [y/N]: ' "${fm}"
  read -r down_ans
  if [ "${down_ans:-n}" = "y" ] || [ "${down_ans:-n}" = "Y" ]; then
    fm_compose "${compose_file}" down -v --remove-orphans
    fm_ok "FM${fm} stack torn down."
  fi
}

main_menu() {
  while true; do
    echo ""
    echo "========================================================================"
    echo " dapr-ledger Failure Modes Interactive Wizard (runtime: ${FM_RUNTIME})"
    echo "========================================================================"
    list_modes
    echo ""
    echo "  [s] Show running failure-mode stacks"
    echo "  [d] Tear down failure-mode stack(s)"
    echo "  [q] Quit"
    echo ""
    printf 'Select a failure mode (1-9) or action: '
    read -r choice
    case "${choice}" in
      [1-9])
        run_scenario "${choice}"
        ;;
      s|S)
        show_running_stacks
        ;;
      d|D)
        teardown_stacks
        ;;
      q|Q)
        echo "Bye."
        exit 0
        ;;
      *)
        fm_warn "Invalid selection: ${choice}"
        ;;
    esac
  done
}

main_menu
