#!/usr/bin/env bash
set -Eeuo pipefail

# FNXVM PCIe GPU / device passthrough (VFIO) helper.
# Validates PCI BDF addresses strictly, verifies vfio-pci driver binding and
# IOMMU group availability, and builds deterministic QEMU pcie-root-port +
# vfio-pci device arguments (with automatic multifunction grouping).
# Maintainer: Daniel G. Cosenza from FNX Labs

: "${VFIO_PCI:=""}"
: "${VFIO_PRIMARY:="N"}"
: "${VFIO_ROMFILE:=""}"
: "${VFIO_MULTIFUNCTION:="Y"}"
: "${VFIO_HIDE_KVM:="Y"}"

VFIO_SYSFS_ROOT="${VFIO_SYSFS_ROOT:-/sys/bus/pci/devices}"
VFIO_DEV_ROOT="${VFIO_DEV_ROOT:-/dev/vfio}"

VFIO_OPTS=""
FNXVM_VFIO_ACTIVE="N"
FNXVM_VFIO_HIDE_KVM="N"

vfioNormalizeBdf() {
  local raw="$1"
  raw="${raw#"${raw%%[![:space:]]*}"}"
  raw="${raw%"${raw##*[![:space:]]}"}"
  raw="${raw,,}"

  if [[ "$raw" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
    printf '%s' "$raw"
    return 0
  fi
  if [[ "$raw" =~ ^[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$ ]]; then
    printf '0000:%s' "$raw"
    return 0
  fi
  return 1
}

vfioValidateRomfile() {
  local path="$1"
  [ -n "$path" ] || return 0
  if [[ ! "$path" =~ ^/[A-Za-z0-9._/@+-]+$ ]] || [[ "$path" == *"/../"* || "$path" == *"/.." ]]; then
    error "Invalid VFIO_ROMFILE '${path}': expected an absolute path without traversal, commas, or whitespace."
    return 1
  fi
  if [ "${VFIO_SKIP_HOST_CHECK:-N}" != "Y" ]; then
    if [ ! -f "$path" ] || [ ! -r "$path" ] || [ ! -s "$path" ]; then
      error "VFIO_ROMFILE '${path}' does not exist, is empty, or is unreadable."
      return 1
    fi
  fi
  return 0
}

vfioCheckHostDevice() {
  local bdf="$1"

  if [ "${VFIO_SKIP_HOST_CHECK:-N}" = "Y" ]; then
    return 0
  fi

  if [ ! -e "${VFIO_DEV_ROOT}/vfio" ]; then
    error "VFIO control device '${VFIO_DEV_ROOT}/vfio' is missing (pass --device /dev/vfio/vfio and --device /dev/vfio/<group>)."
    return 1
  fi

  local dev_dir="${VFIO_SYSFS_ROOT}/${bdf}"
  if [ ! -d "$dev_dir" ]; then
    error "VFIO PCI device '${bdf}' not found under '${VFIO_SYSFS_ROOT}'."
    return 1
  fi

  local drv_link="${dev_dir}/driver"
  local drv_name=""
  if [ -L "$drv_link" ]; then
    drv_name="$(basename "$(readlink "$drv_link")")"
  fi
  if [ "$drv_name" != "vfio-pci" ]; then
    error "VFIO PCI device '${bdf}' is bound to '${drv_name:-none}', not 'vfio-pci'. Bind it to vfio-pci on the host before starting FNXVM."
    return 1
  fi

  local grp_link="${dev_dir}/iommu_group"
  if [ ! -L "$grp_link" ]; then
    error "VFIO PCI device '${bdf}' has no IOMMU group (enable Intel VT-d / AMD-Vi and iommu=pt on the host kernel)."
    return 1
  fi
  local grp_id
  grp_id="$(basename "$(readlink "$grp_link")")"
  if [[ ! "$grp_id" =~ ^[0-9]+$ ]] || [ ! -e "${VFIO_DEV_ROOT}/${grp_id}" ]; then
    error "VFIO IOMMU group device '${VFIO_DEV_ROOT}/${grp_id}' for PCI '${bdf}' is missing (pass --device /dev/vfio/${grp_id})."
    return 1
  fi

  return 0
}

vfioConfigure() {
  VFIO_OPTS=""
  FNXVM_VFIO_ACTIVE="N"
  FNXVM_VFIO_HIDE_KVM="N"

  local raw_list
  raw_list="$(strip "${VFIO_PCI:-}")"
  [ -n "$raw_list" ] || return 0

  local romfile
  romfile="$(strip "${VFIO_ROMFILE:-}")"
  vfioValidateRomfile "$romfile" || exit 2

  if [ "${VFIO_SKIP_HOST_CHECK:-N}" != "Y" ]; then
    if ! qemuHasDevice "vfio-pci"; then
      error "VFIO_PCI requested, but QEMU vfio-pci device is unavailable."
      exit 2
    fi
  fi

  local -a bdfs=()
  local -a slot_order=()
  local -A slot_funcs=()
  local -A seen_bdf=()
  local item norm slot

  IFS=',' read -r -a raw_items <<< "$raw_list"
  for item in "${raw_items[@]}"; do
    item="$(strip "$item")"
    [ -n "$item" ] || continue
    if ! norm="$(vfioNormalizeBdf "$item")"; then
      error "Invalid VFIO_PCI address '${item}'. Expected BDF format '01:00.0' or '0000:01:00.0'."
      exit 2
    fi
    if [ -n "${seen_bdf[$norm]:-}" ]; then
      continue
    fi
    seen_bdf["$norm"]=1
    vfioCheckHostDevice "$norm" || exit 2
    bdfs+=("$norm")
    slot="${norm%.*}"
    if [ -z "${slot_funcs[$slot]:-}" ]; then
      slot_order+=("$slot")
      slot_funcs["$slot"]="$norm"
    else
      slot_funcs["$slot"]+=",$norm"
    fi
  done

  if [ "${#bdfs[@]}" -eq 0 ]; then
    return 0
  fi

  local rp_idx=0
  local first_dev="Y"
  local use_mf="N"
  enabled "$VFIO_MULTIFUNCTION" && use_mf="Y"
  local use_primary="N"
  enabled "$VFIO_PRIMARY" && use_primary="Y"

  for slot in "${slot_order[@]}"; do
    local -a funcs=()
    IFS=',' read -r -a funcs <<< "${slot_funcs[$slot]}"
    local rp_id="vfio_rp${rp_idx}"
    local chassis=$(( 20 + rp_idx ))
    local rp_slot=$(( 20 + rp_idx ))
    local rp_bus="pcie.0"

    VFIO_OPTS+=" -device pcie-root-port,id=${rp_id},bus=${rp_bus},chassis=${chassis},slot=${rp_slot}"

    if [ "${#funcs[@]}" -gt 1 ] && [ "$use_mf" = "Y" ]; then
      # Sort functions numerically so function .0 (or lowest function) gets multifunction=on
      local -a sorted_funcs=()
      while IFS= read -r fn; do
        [ -n "$fn" ] && sorted_funcs+=("$fn")
      done < <(printf '%s\n' "${funcs[@]}" | sort)

      local idx=0
      for bdf in "${sorted_funcs[@]}"; do
        local fn_num="${bdf##*.}"
        local dev_arg="vfio-pci,host=${bdf},bus=${rp_id},addr=0x0.${fn_num}"
        if [ "$idx" -eq 0 ]; then
          dev_arg+=",multifunction=on"
        fi
        if [ "$first_dev" = "Y" ]; then
          if [ "$use_primary" = "Y" ] && [ "${PLATFORM:-x64}" = "x64" ]; then
            dev_arg+=",x-vga=on"
          fi
          [ -n "$romfile" ] && dev_arg+=",romfile=${romfile}"
          first_dev="N"
        fi
        VFIO_OPTS+=" -device ${dev_arg}"
        idx=$(( idx + 1 ))
      done
    else
      local idx=0
      for bdf in "${funcs[@]}"; do
        if [ "$idx" -gt 0 ]; then
          rp_idx=$(( rp_idx + 1 ))
          rp_id="vfio_rp${rp_idx}"
          chassis=$(( 20 + rp_idx ))
          rp_slot=$(( 20 + rp_idx ))
          VFIO_OPTS+=" -device pcie-root-port,id=${rp_id},bus=${rp_bus},chassis=${chassis},slot=${rp_slot}"
        fi
        local dev_arg="vfio-pci,host=${bdf},bus=${rp_id},addr=0x0"
        if [ "$first_dev" = "Y" ]; then
          if [ "$use_primary" = "Y" ] && [ "${PLATFORM:-x64}" = "x64" ]; then
            dev_arg+=",x-vga=on"
          fi
          [ -n "$romfile" ] && dev_arg+=",romfile=${romfile}"
          first_dev="N"
        fi
        VFIO_OPTS+=" -device ${dev_arg}"
        idx=$(( idx + 1 ))
      done
    fi

    rp_idx=$(( rp_idx + 1 ))
  done

  VFIO_OPTS="${VFIO_OPTS# }"
  FNXVM_VFIO_ACTIVE="Y"
  if enabled "$VFIO_HIDE_KVM" && [ "${PLATFORM:-x64}" = "x64" ]; then
    FNXVM_VFIO_HIDE_KVM="Y"
  fi

  info "VFIO PCIe passthrough enabled for ${#bdfs[@]} device(s): ${bdfs[*]}."
  export VFIO_OPTS FNXVM_VFIO_ACTIVE FNXVM_VFIO_HIDE_KVM
  return 0
}
