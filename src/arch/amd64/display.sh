#!/usr/bin/env bash
set -Eeuo pipefail

# FNXVM amd64 display and video acceleration configuration.
# Supports GPU=auto|virtio|virgl|venus|vulkan|qxl|std (plus upstream GPU=Y|N and VGA= overrides),
# optional PCIe GPU passthrough (VFIO_PCI), VNC authentication (password=on), and SPICE (SPICE=Y).

: "${GPU:="auto"}"            # GPU mode: auto | virtio | virgl | venus | vulkan | qxl | std | Y | N
: "${VGA:=""}"                # Optional explicit VGA adapter override
: "${DISPLAY:="web"}"         # Display type: web | vnc | disabled | none
: "${LOSSY:="N"}"             # Lossy VNC compression
: "${VNC_PORT:="5900"}"       # VNC port
: "${RENDERNODE:=""}"         # Optional DRM render node (e.g. /dev/dri/renderD128)
: "${VRAM_SIZE:="4G"}"        # VirtIO GPU Venus hostmem budget (e.g. 256M, 1G, 4G)
: "${VULKAN_ICD:=""}"         # Optional explicit Vulkan ICD JSON path
: "${VULKAN_ALLOW_SW:="N"}"   # Allow software lavapipe ICD for Venus (default N)
: "${SPICE:="N"}"             # Optional SPICE server (authenticated via QMP)
: "${SPICE_PORT:="5901"}"     # SPICE TCP port when SPICE=Y

# Sanitize variables
GPU=$(strip "$GPU")
VGA=$(strip "$VGA")
LOSSY=$(strip "$LOSSY")
DISPLAY=$(strip "$DISPLAY")
VNC_PORT=$(strip "$VNC_PORT")
RENDERNODE=$(strip "$RENDERNODE")
VRAM_SIZE=$(strip "$VRAM_SIZE")
VULKAN_ICD=$(strip "$VULKAN_ICD")
VULKAN_ALLOW_SW=$(strip "$VULKAN_ALLOW_SW")
SPICE=$(strip "$SPICE")
SPICE_PORT=$(strip "$SPICE_PORT")
WSS_SOCKET="${WSS_SOCKET:-$QEMU_DIR/vnc-ws.sock}"
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"

USER_VGA="$VGA"
FNXVM_VNC_ACTIVE="N"
FNXVM_SPICE_ACTIVE="N"
USE_VENUS="N"

if [ -r /run/vfio.sh ]; then
  . /run/vfio.sh
fi

qemuHasDevice() {
  local out
  out="$("$QEMU_BIN" -M "${MACHINE:-q35}" -device help 2>&1 || true)"
  grep -Fq "name \"$1\"" <<< "$out"
}

qemuHasDisplay() {
  local out
  out="$("$QEMU_BIN" -M none -display help 2>&1 || true)"
  grep -qw "$1" <<< "$out"
}

# Normalize GPU mode
case "${GPU,,}" in
  "" | "auto" )                     GPU_MODE="auto" ;;
  "virtio" | "virtio-gpu" | "virtio-vga" ) GPU_MODE="virtio" ;;
  "virgl" | "gl" | "y" | "yes" | "true" | "1" | "on" ) GPU_MODE="virgl" ;;
  "venus" | "vulkan" | "vk" )       GPU_MODE="venus" ;;
  "qxl" )                           GPU_MODE="qxl" ;;
  "std" | "vga" )                   GPU_MODE="std" ;;
  "n" | "no" | "none" | "false" | "0" | "off" ) GPU_MODE="off" ;;
  * )
    error "Invalid GPU value '${GPU}'. Valid values: auto, virtio, virgl, venus, vulkan, qxl, std, none."
    exit 2 ;;
esac

normalizeVramSize() {
  local raw="${1:-4G}"
  raw="${raw// /}"
  raw="${raw^^}"
  raw="${raw//MB/M}"
  raw="${raw//GB/G}"
  if ! numfmt --from=iec "$raw" >/dev/null 2>&1; then
    warn "Invalid VRAM_SIZE '${1}'; defaulting to 4G."
    printf '4G'
    return 0
  fi
  local bytes
  bytes="$(numfmt --from=iec "$raw")"
  if (( bytes < 268435456 )); then
    warn "VRAM_SIZE '${1}' is below minimum 256M; clamping to 256M."
    printf '256M'
    return 0
  fi
  printf '%s' "$raw"
}

detectVulkanVenus() {
  VENUS_REASON=""
  if ! detectRenderNode; then
    VENUS_REASON="$VIRGL_REASON"
    return 1
  fi

  local vga_help
  vga_help="$("$QEMU_BIN" -device virtio-vga-gl,help 2>&1 || true)"
  if ! grep -q 'venus=' <<< "$vga_help" || ! grep -q 'blob=' <<< "$vga_help" || ! grep -q 'hostmem=' <<< "$vga_help"; then
    VENUS_REASON="QEMU virtio-vga-gl lacks venus/blob/hostmem support"
    return 1
  fi

  if [ -n "$VULKAN_ICD" ]; then
    if [ ! -f "$VULKAN_ICD" ] || [ ! -r "$VULKAN_ICD" ]; then
      VENUS_REASON="VULKAN_ICD '${VULKAN_ICD}' does not exist or is unreadable"
      return 1
    fi
    export VK_DRIVER_FILES="$VULKAN_ICD"
    export VK_ICD_FILENAMES="$VULKAN_ICD"
    return 0
  fi

  local found_hw_icd="N"
  local found_nvidia_icd="N"
  local found_sw_icd="N"
  local icd_dir icd_file base
  for icd_dir in /etc/vulkan/icd.d /usr/share/vulkan/icd.d; do
    [ -d "$icd_dir" ] || continue
    for icd_file in "$icd_dir"/*.json; do
      [ -r "$icd_file" ] || continue
      base="$(basename "$icd_file")"
      case "${base,,}" in
        *lvp*|*swiftshader*)
          found_sw_icd="Y" ;;
        *nvidia*)
          found_hw_icd="Y"
          found_nvidia_icd="Y" ;;
        *)
          found_hw_icd="Y" ;;
      esac
    done
  done

  if [ "${GPU_VENDOR:-}" = "0x10de" ] && [ "$found_nvidia_icd" != "Y" ]; then
    if ! enabled "$VULKAN_ALLOW_SW"; then
      VENUS_REASON="NVIDIA render node (${RENDERNODE}) detected, but no NVIDIA Vulkan ICD JSON is mounted (use NVIDIA Container Toolkit / --gpus all, or set VULKAN_ICD)"
      return 1
    fi
  fi

  if [ "$found_hw_icd" = "Y" ]; then
    return 0
  fi

  if enabled "$VULKAN_ALLOW_SW" && [ "$found_sw_icd" = "Y" ]; then
    warn "GPU=venus using software Vulkan ICD (VULKAN_ALLOW_SW=Y); performance will be limited."
    return 0
  fi

  VENUS_REASON="no hardware Vulkan ICD JSON found in /etc/vulkan/icd.d or /usr/share/vulkan/icd.d"
  return 1
}

# Per-guest safe software display defaults:
# - Windows preserves upstream dockur/windows defaults (virtio-vga, or legacy VGA from define/legacy.sh).
# - Haiku requires standard VESA/VGA.
# - Generic Linux/BSD/custom guests default to safe std VGA when no /dev/dri render node is active.
if [ -n "$USER_VGA" ]; then
  SAFE_VGA="$USER_VGA"
elif [ "${FNXVM_MODE:-generic}" = "windows" ] || [[ "${BOOT_MODE,,}" == "windows"* ]]; then
  SAFE_VGA="virtio"
else
  SAFE_VGA="std"
fi

# Fallback when GPU=virgl cannot activate hardware OpenGL (never crash).
if [ "${FNXVM_OS:-}" = "haiku" ]; then
  VIRGL_FALLBACK_VGA="std"
else
  VIRGL_FALLBACK_VGA="virtio"
fi

# Probe for a usable DRM render node (/dev/dri/renderD*).
gpuNodeUsable() {

  local node="$1"
  [[ "$node" =~ ^/dev/dri/renderD[0-9]{3}$ ]] || return 1
  local render_name="${node##*/}"

  local render_number="${render_name#renderD}"
  (( 10#$render_number >= 128 )) || return 1
  [ -c "$node" ] || return 1

  local gpu_fd
  if ! { exec {gpu_fd}<>"$node"; } 2>/dev/null; then
    return 1
  fi
  { exec {gpu_fd}>&-; } 2>/dev/null || true

  local vendor_file="/sys/class/drm/${render_name}/device/vendor"
  if [ -r "$vendor_file" ]; then
    IFS= read -r GPU_VENDOR < "$vendor_file" || GPU_VENDOR=""
    GPU_VENDOR="${GPU_VENDOR,,}"
  else
    GPU_VENDOR=""
  fi

  return 0
}

detectRenderNode() {

  VIRGL_REASON=""
  GPU_VENDOR=""
  local found_any="N"

  if ! qemuHasDisplay "egl-headless"; then
    VIRGL_REASON="QEMU egl-headless OpenGL module is not available"
    return 1
  fi

  if ! qemuHasDevice "virtio-vga-gl"; then
    VIRGL_REASON="QEMU virtio-vga-gl device module is not available"
    return 1
  fi

  if [ -n "$RENDERNODE" ]; then
    if ! gpuNodeUsable "$RENDERNODE"; then
      VIRGL_REASON="DRM render node '${RENDERNODE}' is missing or inaccessible (check --device /dev/dri and render group GID)"
      return 1
    fi
    return 0
  fi

  if [ ! -d /dev/dri ]; then
    VIRGL_REASON="'/dev/dri' is not present in the container (pass --device /dev/dri)"
    return 1
  fi

  local node
  for node in /dev/dri/renderD*; do
    [ -e "$node" ] || continue
    found_any="Y"
    if gpuNodeUsable "$node"; then
      RENDERNODE="$node"
      return 0
    fi
  done

  if [ "$found_any" != "Y" ]; then
    VIRGL_REASON="'/dev/dri' contains no renderD* nodes"
  else
    VIRGL_REASON="no accessible /dev/dri/renderD* node found (check render group permissions)"
  fi

  return 1
}

USE_VIRGL="N"

case "$GPU_MODE" in
  "off" )
    VGA="$SAFE_VGA" ;;
  "std" )
    VGA="std" ;;
  "virtio" )
    VGA="virtio" ;;
  "qxl" )
    if qemuHasDevice "qxl-vga"; then
      VGA="qxl-vga"
    else
      warn "GPU=qxl requested, but QEMU qxl-vga module is unavailable; falling back to '${SAFE_VGA}'."
      VGA="$SAFE_VGA"
    fi ;;
  "virgl" )
    if detectRenderNode; then
      USE_VIRGL="Y"
      VGA="virtio-vga-gl"
    else
      warn "GPU=virgl requested, but ${VIRGL_REASON}; falling back to software rendering (${VIRGL_FALLBACK_VGA})."
      VGA="$VIRGL_FALLBACK_VGA"
    fi ;;
  "venus" )
    VRAM_SIZE="$(normalizeVramSize "$VRAM_SIZE")"
    if [ "${FNXVM_MODE:-generic}" = "windows" ] || [[ "${BOOT_MODE,,}" == "windows"* ]]; then
      warn "GPU=venus requested for a Windows guest: upstream virtio-win lacks a production Venus Vulkan WDDM driver; for Windows 3D gaming use VFIO_PCI GPU passthrough."
    fi
    if detectVulkanVenus; then
      USE_VIRGL="Y"
      USE_VENUS="Y"
      RAM_BACKEND="memfd"
      export RAM_BACKEND
      VGA="virtio-vga-gl,blob=true,venus=true,hostmem=${VRAM_SIZE}"
    elif detectRenderNode; then
      warn "GPU=venus requested, but ${VENUS_REASON}; falling back to VirGL OpenGL on ${RENDERNODE}."
      USE_VIRGL="Y"
      VGA="virtio-vga-gl"
    else
      warn "GPU=venus requested, but ${VENUS_REASON}; falling back to software rendering (${VIRGL_FALLBACK_VGA})."
      VGA="$VIRGL_FALLBACK_VGA"
    fi ;;
  "auto" )
    # In auto mode, only probe VirGL for guests with native Mesa VirGL support
    # when no explicit VGA override was supplied; Windows, Haiku, and BSD keep safe defaults.
    if [ -z "$USER_VGA" ] && \
       [ "${FNXVM_MODE:-generic}" != "windows" ] && \
       [[ "${BOOT_MODE,,}" != "windows"* ]] && \
       [[ "${FNXVM_OS:-}" != "haiku" ]] && \
       [[ "${FNXVM_OS:-}" != "freebsd" ]] && \
       [[ "${FNXVM_OS:-}" != "daemonarchy" ]] && \
       detectRenderNode; then
      USE_VIRGL="Y"
      VGA="virtio-vga-gl"
    else
      VGA="$SAFE_VGA"
    fi ;;
esac

VGA_DEVICE="${VGA%%,*}"
VGA_OPTIONS="${VGA#"$VGA_DEVICE"}"

case "${VGA_DEVICE,,}" in
  "std" | "vga" )
    VGA_DEVICE="VGA"
    VGA_ARG="-device" ;;
  "vmware" | "vmware-svga" )
    VGA_DEVICE="vmware-svga"
    VGA_ARG="-device" ;;
  "qxl" | "qxl-vga" )
    VGA_DEVICE="qxl-vga"
    VGA_ARG="-device" ;;
  "virtio" )
    VGA_DEVICE="virtio-vga"
    VGA_ARG="-device" ;;
  "virtio-"* )
    VGA_DEVICE="${VGA_DEVICE,,}"
    VGA_ARG="-device" ;;
  * )
    VGA_ARG="-vga" ;;
esac

VGA="${VGA_DEVICE}${VGA_OPTIONS}"
VGA_ARG+=" ${VGA}"

# QEMU accepts a VNC display number rather than a TCP port,
# so translate the configured port back to its :N display index.
if [[ ! "$VNC_PORT" =~ ^[0-9]+$ ]] || (( 10#$VNC_PORT < 5900 || 10#$VNC_PORT > 65535 )); then
  error "Invalid VNC_PORT '${VNC_PORT}'. Expected an integer between 5900 and 65535."
  exit 2
fi
port=$(( 10#$VNC_PORT - 5900 ))

LOSSY_OPT=""
enabled "$LOSSY" && LOSSY_OPT=",lossy=on"

# Preserve the historic :0 setting as an alias for the managed web display.
[[ "$DISPLAY" == ":0" ]] && DISPLAY="web"

SPICE_OPTS=""
if enabled "$SPICE"; then
  if [[ ! "$SPICE_PORT" =~ ^[0-9]+$ ]] || (( 10#$SPICE_PORT < 1 || 10#$SPICE_PORT > 65535 )); then
    error "Invalid SPICE_PORT '${SPICE_PORT}'. Expected an integer between 1 and 65535."
    exit 2
  fi
  SPICE_PORT="$(( 10#$SPICE_PORT ))"
  if compgen -G '/usr/lib/*/qemu/ui-spice-core.so' >/dev/null 2>&1 || \
     "$QEMU_BIN" -spice help >/dev/null 2>&1; then
    SPICE_GL_OPT=""
    if [ "$USE_VIRGL" = "Y" ]; then
      SPICE_GL_OPT=",gl=on,rendernode=${RENDERNODE}"
    fi
    SPICE_OPTS=" -spice port=${SPICE_PORT},addr=0.0.0.0,agent-mouse=on${SPICE_GL_OPT}"
    FNXVM_SPICE_ACTIVE="Y"
  else
    warn "SPICE=Y requested, but QEMU SPICE module is unavailable; continuing with VNC/noVNC."
  fi
fi

if [ "$USE_VIRGL" = "Y" ]; then
  if [ "$USE_VENUS" = "Y" ]; then
    info "Hardware Vulkan (Venus + VirGL) enabled on ${RENDERNODE} using ${VGA_DEVICE} (hostmem=${VRAM_SIZE}, RAM_BACKEND=memfd)."
  else
    info "Hardware OpenGL (VirGL) enabled on ${RENDERNODE} using ${VGA_DEVICE}."
  fi
  DISPLAY_OPTS="-display egl-headless,rendernode=${RENDERNODE} ${VGA_ARG}"
  case "${DISPLAY,,}" in
    "vnc" )
      DISPLAY_OPTS+=" -vnc :${port},password=on${LOSSY_OPT}"
      FNXVM_VNC_ACTIVE="Y" ;;
    "web" )
      DISPLAY_OPTS+=" -vnc :${port},websocket=unix:${WSS_SOCKET},password=on${LOSSY_OPT}"
      FNXVM_VNC_ACTIVE="Y" ;;
  esac
else
  case "${DISPLAY,,}" in
    "vnc" )
      DISPLAY_OPTS="-display vnc=:${port},password=on${LOSSY_OPT} ${VGA_ARG}"
      FNXVM_VNC_ACTIVE="Y" ;;
    "web" )
      DISPLAY_OPTS="-display vnc=:${port},websocket=unix:${WSS_SOCKET},password=on${LOSSY_OPT} ${VGA_ARG}"
      FNXVM_VNC_ACTIVE="Y" ;;
    "disabled" )
      DISPLAY_OPTS="-display none ${VGA_ARG}" ;;
    "none" )
      DISPLAY_OPTS="-display none -vga none" ;;
    * )
      DISPLAY_OPTS="-display ${DISPLAY} ${VGA_ARG}" ;;
  esac
fi

DISPLAY_OPTS+="${SPICE_OPTS}"

if declare -F vfioConfigure >/dev/null 2>&1; then
  vfioConfigure
  if [ "${FNXVM_VFIO_ACTIVE:-N}" = "Y" ] && enabled "${VFIO_PRIMARY:-N}" && [ "$GPU_MODE" = "off" ] && [[ "${DISPLAY,,}" == "none" || "${DISPLAY,,}" == "disabled" ]]; then
    DISPLAY_OPTS="-display none -vga none${SPICE_OPTS}"
  fi
fi

export FNXVM_VNC_ACTIVE FNXVM_SPICE_ACTIVE USE_VENUS

return 0
