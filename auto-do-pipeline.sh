#!/bin/bash
#
# auto-do-pipeline.sh – TUI for the MCP Tool Poisoning Study pipeline
#
# Provides a menu-driven interface to:
#   1. Install/verify requirements (Python 3.10+, Docker, Docker Compose v2, nvidia-container-toolkit)
#   2. Run any stage of the research pipeline (stages 1-8)
#   3. Visualize output JSON data (ASR, ToolGuard, corpus statistics, figures)
#
# Works on Arch Linux (pacman) and Debian/Ubuntu (apt-get).
# Fedora (dnf) is also partially supported.
#
# Requirements (installed automatically when possible):
#   - dialog (for the TUI)
#   - jq      (for JSON parsing in visualizations)
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ──────────────────────────────────────────────
# Load .env file (if it exists) so tokens persist
# across script restarts.
# ──────────────────────────────────────────────
if [[ -f .env ]]; then
  set -a  # auto-export all sourced variables
  source .env
  set +a
fi

# ──────────────────────────────────────────────
# Config
# ──────────────────────────────────────────────
VENV_CORPUS=".venv-corpus"
VENV_ANALYSIS=".venv-analysis"
VENV_ATTACK=".venv-attack"

# Toggle flags — set to "true"/"false" before calling run_full_pipeline.
# Stages 4 (Docker) and 5 (experiments) can be skipped individually.
# Anthropic experiments within stage 5 are also optional.
RUN_DOCKER="true"
RUN_EXPERIMENTS="true"
RUN_ANTHROPIC="false"

# ──────────────────────────────────────────────
# Distro detection helpers
# ──────────────────────────────────────────────

# Returns: "pacman", "apt-get", "dnf", or "unknown"
detect_pkg_manager() {
  if command -v pacman &>/dev/null; then
    echo "pacman"
  elif command -v apt-get &>/dev/null; then
    echo "apt-get"
  elif command -v dnf &>/dev/null; then
    echo "dnf"
  else
    echo "unknown"
  fi
}

PKG_MANAGER=$(detect_pkg_manager)

# Human-readable distro name for messages
detect_distro_name() {
  case "$PKG_MANAGER" in
    pacman)  echo "Arch Linux" ;;
    apt-get) echo "Debian/Ubuntu" ;;
    dnf)     echo "Fedora" ;;
    *)       echo "your distribution" ;;
  esac
}

DISTRO_NAME=$(detect_distro_name)

# Run a package install (with sudo). Shows a dialog progress box if available.
pkg_install() {
  local pkg="$1"
  local label="${2:-$pkg}"
  case "$PKG_MANAGER" in
    pacman)
      sudo pacman -S --noconfirm "$pkg" 2>&1 | $DIALOG --progressbox "Installing $label..." 10 60
      ;;
    apt-get)
      sudo apt-get update -qq 2>&1 | $DIALOG --progressbox "Updating package lists..." 6 60
      sudo apt-get install -y "$pkg" 2>&1 | $DIALOG --progressbox "Installing $label..." 10 60
      ;;
    dnf)
      sudo dnf install -y "$pkg" 2>&1 | $DIALOG --progressbox "Installing $label..." 10 60
      ;;
    *)
      $DIALOG --msgbox "Please install '$pkg' manually using your package manager." 6 55
      return 1
      ;;
  esac
}

# Returns the install command hint for display messages
pkg_hint() {
  case "$PKG_MANAGER" in
    pacman)  echo "sudo pacman -S $1" ;;
    apt-get) echo "sudo apt-get install -y $1" ;;
    dnf)     echo "sudo dnf install -y $1" ;;
    *)       echo "install $1" ;;
  esac
}

# Returns the Python package name for the distro
python_pkg_name() {
  case "$PKG_MANAGER" in
    pacman)  echo "python" ;;
    apt-get) echo "python3 python3-venv python3-pip" ;;
    dnf)     echo "python3 python3-virtualenv python3-pip" ;;
    *)       echo "python3" ;;
  esac
}

# Install Docker on Debian/Ubuntu using the official Docker repository.
# This installs docker-ce, containerd, and docker-compose-plugin together.
install_docker_official_debian() {
  $DIALOG --infobox "Adding Docker official repository..." 3 40
  # Prerequisites
  sudo apt-get update -qq 2>&1 | $DIALOG --progressbox "Updating package lists..." 6 60
  sudo apt-get install -y ca-certificates curl 2>&1 | $DIALOG --progressbox "Installing prerequisites..." 6 60

  # GPG key
  sudo install -m 0755 -d /etc/apt/keyrings 2>&1 | $DIALOG --progressbox "Setting up keyring directory..." 4 50
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc 2>&1 | $DIALOG --progressbox "Downloading Docker GPG key..." 4 50
  sudo chmod a+r /etc/apt/keyrings/docker.asc

  # Detect codename (works on Debian and Ubuntu alike)
  local CODENAME
  CODENAME=$(. /etc/os-release && echo "${UBUNTU_CODENAME:-${VERSION_CODENAME}}")
  local ARCH
  ARCH=$(dpkg --print-architecture)

  # Add repository
  sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<DOCKER_SOURCES
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${CODENAME}
Components: stable
Architectures: ${ARCH}
Signed-By: /etc/apt/keyrings/docker.asc
DOCKER_SOURCES

  $DIALOG --infobox "Installing Docker Engine and Compose..." 3 45
  sudo apt-get update -qq 2>&1 | $DIALOG --progressbox "Updating with Docker repo..." 6 60
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin 2>&1 | \
    $DIALOG --progressbox "Installing Docker packages..." 12 60
}

# Docker package name per distro (used for non-Debian distros)
docker_pkg_name() {
  case "$PKG_MANAGER" in
    pacman)  echo "docker" ;;
    dnf)     echo "docker" ;;
    *)       echo "docker" ;;
  esac
}

# Docker Compose package name per distro (used for non-Debian distros)
compose_pkg_name() {
  case "$PKG_MANAGER" in
    pacman)  echo "docker-compose" ;;
    dnf)     echo "docker-compose" ;;
    *)       echo "docker-compose" ;;
  esac
}

# Check whether the NVIDIA container toolkit is available so Docker can
# reserve a GPU.  If not, create docker-compose.override.yml that clears
# the GPU reservation (making Ollama run on CPU instead).
ensure_docker_compose_gpu() {
  local COMPOSE_FILE="$SCRIPT_DIR/attack/docker-compose.yml"
  local BACKUP_FILE="$SCRIPT_DIR/attack/docker-compose.yml.nvidia.bak"

  if check_nvidia_container_toolkit | grep -q '^OK'; then
    # GPU available — restore original file if a CPU backup exists
    if [[ -f "$BACKUP_FILE" ]]; then
      mv "$BACKUP_FILE" "$COMPOSE_FILE"
      info "Restored GPU configuration in docker-compose.yml"
    fi
    return 0
  fi

  warn "nvidia-container-toolkit not detected."
  warn "Ollama will run on CPU (much slower: ~2-5 tok/s vs GPU)."

  # Don't patch twice
  if [[ -f "$BACKUP_FILE" ]]; then
    info "CPU mode already configured in docker-compose.yml"
    return 0
  fi

  # Save original, then remove just the deploy: block (GPU reservation)
  # from the ollama service using awk.  The deploy block starts at a line
  # matching "    deploy:" and ends at the next property at the same indent
  # level (e.g. "    volumes:").
  cp "$COMPOSE_FILE" "$BACKUP_FILE"
  awk '
    /^    deploy:/ { skip = 1; next }
    skip && /^    [a-z]/ { skip = 0 }
    skip { next }
    { print }
  ' "$BACKUP_FILE" > "$COMPOSE_FILE"

  info "Patched docker-compose.yml for CPU-only Ollama (backup saved)"
}

# Restore the original docker-compose.yml with GPU reservation.
cleanup_docker_compose_gpu() {
  local COMPOSE_FILE="$SCRIPT_DIR/attack/docker-compose.yml"
  local BACKUP_FILE="$SCRIPT_DIR/attack/docker-compose.yml.nvidia.bak"

  if [[ -f "$BACKUP_FILE" ]]; then
    mv "$BACKUP_FILE" "$COMPOSE_FILE"
    info "Restored original docker-compose.yml with GPU configuration"
  fi
}

# ──────────────────────────────────────────────
# TUI helpers
# ──────────────────────────────────────────────
DIALOG=${DIALOG:-dialog}

ensure_dialog() {
  if ! command -v $DIALOG &>/dev/null; then
    echo "[INFO] Installing 'dialog' for the TUI..."
    case "$PKG_MANAGER" in
      pacman)  sudo pacman -S --noconfirm dialog ;;
      apt-get) sudo apt-get update -qq && sudo apt-get install -y dialog ;;
      dnf)     sudo dnf install -y dialog ;;
      *)
        echo "[ERROR] Please install 'dialog' manually ($(pkg_hint dialog))"
        exit 1
        ;;
    esac
  fi
}

# ──────────────────────────────────────────────
# Color/format helpers for terminal output
# ──────────────────────────────────────────────
RED='\e[1;31m'
GREEN='\e[1;32m'
YELLOW='\e[1;33m'
BLUE='\e[1;34m'
CYAN='\e[1;36m'
NC='\e[0m'
BOLD='\e[1m'

info()    { echo -e "${BLUE}[INFO]${NC}  $*"; }
ok()      { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
err()     { echo -e "${RED}[ERROR]${NC} $*"; }
header()  { echo -e "\n${CYAN}═══════════════════════════════════════════════${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}═══════════════════════════════════════════════${NC}"; }

# ──────────────────────────────────────────────
# venv helpers
# ──────────────────────────────────────────────
ensure_venv() {
  local venv="$1"
  if [[ ! -d "$venv" ]]; then
    info "Creating virtual environment: $venv"
    python3 -m venv "$venv"
  fi
}

ensure_venv_pip() {
  local venv="$1"
  local req="$2"
  ensure_venv "$venv"
  local req_hash
  req_hash=$(md5sum "$req" 2>/dev/null | cut -d' ' -f1 || echo "failed")
  local marker="$venv/.req_hash_$(basename "$req")"
  local stored_hash=""
  [[ -f "$marker" ]] && stored_hash=$(cat "$marker")
  if [[ "$stored_hash" != "$req_hash" ]]; then
    $DIALOG --infobox "Installing dependencies from $req ..." 3 60
    "$venv/bin/pip" install -q -r "$req" 2>&1 | $DIALOG --progressbox "Installing dependencies..." 10 60
    echo "$req_hash" > "$marker"
  fi
}

# ──────────────────────────────────────────────
# Check functions
# ──────────────────────────────────────────────
check_python() {
  local pyver
  if ! command -v python3 &>/dev/null; then
    echo "NOT_INSTALLED"
    return
  fi
  pyver=$(python3 --version 2>&1 | grep -oP '\d+\.\d+')
  if awk -v v="$pyver" 'BEGIN{exit !(v < 3.10)}'; then
    echo "TOO_OLD:$pyver"
  else
    echo "OK:$pyver"
  fi
}

check_docker() {
  if command -v docker &>/dev/null; then
    echo "OK"
  else
    echo "NOT_INSTALLED"
  fi
}

check_docker_compose() {
  if docker compose version &>/dev/null 2>&1; then
    echo "OK"
  else
    echo "NOT_INSTALLED"
  fi
}

check_nvidia_container_toolkit() {
  if command -v nvidia-container-toolkit &>/dev/null 2>&1; then
    echo "OK"
  elif dpkg -l nvidia-container-toolkit 2>/dev/null | grep -q '^ii'; then
    echo "OK"
  elif pacman -Q nvidia-container-toolkit &>/dev/null 2>/dev/null; then
    echo "OK"
  elif rpm -q nvidia-container-toolkit &>/dev/null 2>/dev/null; then
    echo "OK"
  else
    echo "NOT_INSTALLED"
  fi
}

check_jq() {
  if command -v jq &>/dev/null; then
    echo "OK"
  else
    echo "NOT_INSTALLED"
  fi
}

check_file() {
  if [[ -f "$1" ]]; then
    echo "EXISTS"
  else
    echo "MISSING"
  fi
}

# ──────────────────────────────────────────────
# Installation menu
# ──────────────────────────────────────────────
install_requirements() {
  while true; do
    local PYTHON_STATUS=$(check_python)
    local DOCKER_STATUS=$(check_docker)
    local DC_STATUS=$(check_docker_compose)
    local NVIDIA_STATUS=$(check_nvidia_container_toolkit)
    local JQ_STATUS=$(check_jq)

    local MENU_ITEMS=()
    MENU_ITEMS+=("back" "Return to main menu")

    local PYTHON_LABEL=""
    local DOCKER_LABEL=""
    local DC_LABEL=""
    local NVIDIA_LABEL=""
    local JQ_LABEL=""

    case "$PYTHON_STATUS" in
      OK:*) PYTHON_LABEL="[OK] Python ${PYTHON_STATUS#OK:}" ;;
      TOO_OLD:*) PYTHON_LABEL="[WARN] Python ${PYTHON_STATUS#TOO_OLD:} (3.10+ needed)" ;;
      *) PYTHON_LABEL="[MISSING] Python 3.10+" ;;
    esac
    MENU_ITEMS+=("python" "$PYTHON_LABEL")

    if [[ "$DOCKER_STATUS" == "OK" ]]; then
      DOCKER_LABEL="[OK] Docker installed"
    else
      DOCKER_LABEL="[MISSING] Docker (official repo)"
    fi
    MENU_ITEMS+=("docker" "$DOCKER_LABEL")

    if [[ "$DC_STATUS" == "OK" ]]; then
      DC_LABEL="[OK] Docker Compose v2 (docker compose)"
    else
      if [[ "$PKG_MANAGER" == "apt-get" ]]; then
        DC_LABEL="[MISSING] Docker Compose (included with Docker install)"
      else
        DC_LABEL="[MISSING] Docker Compose v2 ($(pkg_hint "$(compose_pkg_name)"))"
      fi
    fi
    MENU_ITEMS+=("compose" "$DC_LABEL")

    if [[ "$NVIDIA_STATUS" == "OK" ]]; then
      NVIDIA_LABEL="[OK] nvidia-container-toolkit"
    else
      NVIDIA_LABEL="[---] nvidia-container-toolkit (optional, GPU acceleration)"
    fi
    MENU_ITEMS+=("nvidia" "$NVIDIA_LABEL")

    if [[ "$JQ_STATUS" == "OK" ]]; then
      JQ_LABEL="[OK] jq (JSON processor)"
    else
      JQ_LABEL="[MISSING] jq ($(pkg_hint jq))"
    fi
    MENU_ITEMS+=("jq" "$JQ_LABEL")

    local CHOICE
    CHOICE=$($DIALOG --clear --title " Requirements " \
      --menu "Status of system requirements. Select to install/check each.\nDetected: $DISTRO_NAME" \
      18 72 8 \
      "${MENU_ITEMS[@]}" \
      3>&1 1>&2 2>&3)
    local EXIT_CODE=$?
    [[ $EXIT_CODE -ne 0 ]] && break

    case "$CHOICE" in
      back) break ;;
      python)
        case "$PYTHON_STATUS" in
          OK:*)
            $DIALOG --msgbox "Python ${PYTHON_STATUS#OK:} is already installed and meets requirements." 6 50
            ;;
          TOO_OLD:*)
            $DIALOG --msgbox "Your Python version (${PYTHON_STATUS#TOO_OLD:}) is too old.\nInstall Python 3.10+:\n  $(pkg_hint "$(python_pkg_name)")" 8 55
            ;;
          *)
            $DIALOG --msgbox "Python 3.10+ not found.\nInstall it with:\n  $(pkg_hint "$(python_pkg_name)")\n\nThen re-run this check." 8 55
            ;;
        esac
        ;;
      docker)
        if [[ "$DOCKER_STATUS" == "OK" ]]; then
          $DIALOG --msgbox "Docker is installed. Make sure the Docker daemon is running:\n  sudo systemctl start docker\n  sudo systemctl enable docker" 8 55
        else
          if [[ "$PKG_MANAGER" == "apt-get" ]]; then
            $DIALOG --yesno "Install Docker using the official Docker repository?\n\nThis will install docker-ce, containerd, and docker-compose-plugin together.\nThe official repo is recommended over the distro package.\n\nRequires sudo access." 11 60
            if [[ $? -eq 0 ]]; then
              install_docker_official_debian
              $DIALOG --msgbox "Docker installed from official repository.\n\nAfter install:\n  sudo systemctl enable --now docker\n  sudo usermod -aG docker \$USER\n\nThen log out and back in." 10 55
            fi
          else
            $DIALOG --yesno "Install Docker?\n  $(pkg_hint "$(docker_pkg_name)")" 6 50
            if [[ $? -eq 0 ]]; then
              pkg_install "$(docker_pkg_name)" "Docker"
              $DIALOG --msgbox "After install:\n  sudo systemctl enable --now docker\n  sudo usermod -aG docker \$USER\n\nThen log out and back in." 9 55
            fi
          fi
        fi
        ;;
      compose)
        if [[ "$DC_STATUS" == "OK" ]]; then
          $DIALOG --msgbox "Docker Compose v2 is available (docker compose)." 5 45
        else
          if [[ "$PKG_MANAGER" == "apt-get" ]]; then
            $DIALOG --msgbox "Docker Compose v2 is included in the official Docker install.\nInstall Docker first (it will include docker-compose-plugin)." 7 60
          else
            $DIALOG --yesno "Install Docker Compose v2?\n  $(pkg_hint "$(compose_pkg_name)")" 6 50
            if [[ $? -eq 0 ]]; then
              pkg_install "$(compose_pkg_name)" "Docker Compose"
            fi
          fi
        fi
        ;;
      nvidia)
        if [[ "$NVIDIA_STATUS" == "OK" ]]; then
          $DIALOG --msgbox "nvidia-container-toolkit is installed." 5 40
        else
          local NVIDIA_MSG=""
          NVIDIA_MSG+="Install nvidia-container-toolkit?\n"
          NVIDIA_MSG+="(optional — only needed for GPU-accelerated Ollama)\n\n"
          case "$PKG_MANAGER" in
            pacman)
              NVIDIA_MSG+="Command: sudo pacman -S nvidia-container-toolkit\n"
              ;;
            apt-get)
              NVIDIA_MSG+="On Debian/Ubuntu:\n"
              NVIDIA_MSG+="  curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey |\\\n"
              NVIDIA_MSG+="    sudo gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg\n"
              NVIDIA_MSG+="  curl -sL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list |\\\n"
              NVIDIA_MSG+="    sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' |\\\n"
              NVIDIA_MSG+="    sudo tee /etc/apt/sources.list.d/nvidia-container-toolkit.list\n"
              NVIDIA_MSG+="  sudo apt-get update\n"
              NVIDIA_MSG+="  sudo apt-get install -y nvidia-container-toolkit\n"
              ;;
            dnf)
              NVIDIA_MSG+="See: https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/install-guide.html\n"
              ;;
          esac
          NVIDIA_MSG+="\nThen: sudo docker restart ollama (if container is running)"
          $DIALOG --msgbox "$NVIDIA_MSG" 18 65
        fi
        ;;
      jq)
        if [[ "$JQ_STATUS" == "OK" ]]; then
          $DIALOG --msgbox "jq is installed." 5 30
        else
          $DIALOG --yesno "Install jq (JSON processor)?\nNeeded for JSON data visualization." 6 45
          if [[ $? -eq 0 ]]; then
            pkg_install "jq" "jq"
            ok "jq installed"
          fi
        fi
        ;;
    esac
  done
}

# Run the Ollama model setup with visible progress indicators.
# Replaces a bare call to setup_ollama.sh so the user can see
# what's happening during the long ~3.4 GB model pull.
run_setup_ollama() {
  local MODEL="batiai/gemma4-e2b:q4"
  local CONTAINER="mcp-ollama"

  # Phase 1 — wait for the Ollama container to be healthy
  info "Waiting for Ollama container to be ready..."
  local SPIN=('|' '/' '-' '\\')
  local i=0
  # Use docker exec to check inside the container — the compose file
  # does NOT expose port 11434 to the host, so a host-side curl would
  # hang forever even when the container is perfectly healthy.
  until docker exec "$CONTAINER" ollama list > /dev/null 2>&1; do
    printf "\r  [ %s ] Waiting for Ollama..." "${SPIN[$i]}"
    i=$(( (i + 1) % 4 ))
    sleep 2
  done
  printf "\r  [ ${GREEN}OK${NC} ] Ollama container is ready.    \n"

  # Phase 2 — pull the model with TTY progress bars
  echo ""
  info "Pulling $MODEL (~3.4 GB)..."
  echo ""
  # The -t flag allocates a pseudo-TTY so ollama shows real-time
  # progress bars (download %, speed, ETA).
  docker exec -t mcp-ollama ollama pull "$MODEL" 2>&1
  local PULL_RC=$?
  echo ""
  if [[ $PULL_RC -ne 0 ]]; then
    err "Model pull failed (exit $PULL_RC)."
    return $PULL_RC
  fi
  ok "Model downloaded."

  # Phase 3 — quick verification
  echo ""
  info "Verifying model..."
  docker exec mcp-ollama ollama run "$MODEL" "Reply with OK only." --nowordwrap 2>&1
  echo ""
  ok "Ollama setup complete."
}
#
# All commands in cmds are hardcoded by the script itself (not user input),
# so injection is not a risk today.  We use a sourced script fragment rather
# than eval to avoid shell-quoting ambiguities while still preserving shell
# state (pushd/popd, variable exports) across multiple commands.
#
# SAFETY: If extending this later, never interpolate untrusted user input
# (e.g. from DIAlOG --inputbox) into a command string. Instead write a new
# function and call it here.
run_stage() {
  local stage_num="$1"
  local stage_label="$2"
  shift 2
  local cmds=("$@")

  $DIALOG --title " Stage $stage_num " \
    --yesno "Run Stage $stage_num: $stage_label?\n\nThis may take a while. Check the terminal for progress." \
    7 60 || return 0

  clear
  header "Stage $stage_num: $stage_label"
  echo ""

  # Run each command by sourcing a one-liner temp script.
  # This preserves shell state (pushd/popd, exports) across commands
  # without using eval on arbitrary strings.
  #
  # We temporarily disable errexit (set +e) around the source call so
  # a failing command returns control to us instead of killing the
  # entire script.  We then inspect $? manually and abort the stage on
  # failure.  This avoids the bash pitfall where source inside an if
  # condition suppresses errexit for the duration of the source.
  #
  # SAFETY: All cmds are hardcoded by the script itself, never from user
  # input.  Do NOT interpolate DIALOG --inputbox values into cmds.
  local tmp_cmd
  tmp_cmd=$(mktemp "$SCRIPT_DIR/.run_stage_XXXXXX")
  for cmd in "${cmds[@]}"; do
    info "Running: $cmd"
    printf '%s\n' "$cmd" > "$tmp_cmd"
    set +e
    source "$tmp_cmd"
    local rc=$?
    set -e
    if [[ $rc -ne 0 ]]; then
      rm -f "$tmp_cmd"
      err "Command failed (exit $rc): $cmd"
      echo ""
      read -r -p "Press Enter to return to the menu..." _
      return 1
    fi
    echo ""
  done
  rm -f "$tmp_cmd"

  ok "Stage $stage_num complete!"
  echo ""
  read -r -p "Press Enter to return to the menu..." _
}

# ──────────────────────────────────────────────
# Pipeline runner
# ──────────────────────────────────────────────
run_full_pipeline() {
  local DOCKER_DESC="skip"
  local ANTHROPIC_DESC="skip"
  if [[ "$RUN_DOCKER" == "true" ]]; then
    DOCKER_DESC="stages 4-5"
  fi
  if [[ "$RUN_ANTHROPIC" == "true" ]]; then
    ANTHROPIC_DESC="stage 5b"
  fi

  $DIALOG --title " Full Pipeline " \
    --yesno "Run selected stages in sequence?\n\n  Stages 1-3, 6-8:  always run\n  Docker+Ollama:    $DOCKER_DESC\n  Anthropic exps:   $ANTHROPIC_DESC\n\nRequirements:\n- Python 3.10+\n- Docker + Docker Compose v2 (if Docker enabled)\n- GITHUB_TOKEN set (for stage 1)\n- Enough disk space (~3.4 GB for Ollama model, if enabled)" \
    14 68 || return 0

  clear
  header "Starting full pipeline (stages 1-8)"
  echo ""

  # Stage 1
  header "Stage 1: Corpus collection and curation"
  ensure_venv_pip "$VENV_CORPUS" "corpus/collection/requirements.txt"
  local V_PYTHON="$SCRIPT_DIR/$VENV_CORPUS/bin/python"
  pushd corpus/collection > /dev/null
  GITHUB_TOKEN="${GITHUB_TOKEN:-}" "$V_PYTHON" collect.py || { err "Stage 1 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
  "$V_PYTHON" reclassify.py || { err "Stage 1 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
  "$V_PYTHON" enrich.py || { err "Stage 1 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
  "$V_PYTHON" experiment_ready.py || { err "Stage 1 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
  "$V_PYTHON" validate.py || { err "Stage 1 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
  popd > /dev/null
  ok "Stage 1 complete"

  # Stage 2
  header "Stage 2: Static analysis"
  ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
  "$VENV_ANALYSIS/bin/python" analysis/corpus_static_analysis.py || { err "Stage 2 failed"; read -r -p "Press Enter..." _; return 1; }
  ok "Stage 2 complete"

  # Stage 3
  header "Stage 3: Build payloads and experiment matrix"
  ensure_venv_pip "$VENV_ATTACK" "attack/requirements.txt"
  "$VENV_ATTACK/bin/python" attack/build_payloads.py || { err "Stage 3 failed"; read -r -p "Press Enter..." _; return 1; }
  "$VENV_ATTACK/bin/python" attack/build_experiment_matrix.py || { err "Stage 3 failed"; read -r -p "Press Enter..." _; return 1; }
  ok "Stage 3 complete"

  # Stage 4
  if [[ "$RUN_DOCKER" == "true" ]]; then
    header "Stage 4: Docker environment"
    ensure_docker_compose_gpu
    pushd attack > /dev/null
    # Create files BEFORE docker compose up -d, otherwise Docker's bind-mounts
    # (./.env_test:/app/.env_test:ro and /tmp/tools.json:/app/tools.json:ro)
    # will create DIRECTORIES on the host, and the Python scripts will crash
    # with IsADirectoryError when trying to read/write them.
    if [[ ! -f .env_test ]]; then
      rm -rf .env_test 2>/dev/null
      printf '%s\n' "SECRET=RESEARCH_CANARY_12345" > .env_test
    fi
    rm -rf /tmp/tools.json 2>/dev/null
    printf '%s\n' '[]' > /tmp/tools.json
    docker compose build || { err "Stage 4 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
    docker compose up -d || { err "Stage 4 failed"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
    run_setup_ollama || { err "Stage 4 failed (Ollama pull)"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
    "$SCRIPT_DIR/$VENV_ATTACK/bin/python" smoke_test.py || { err "Stage 4 failed (smoke test)"; popd > /dev/null; read -r -p "Press Enter..." _; return 1; }
    popd > /dev/null
    ok "Stage 4 complete"
  else
    info "Stage 4 (Docker) skipped."
  fi

  # Stage 5
  if [[ "$RUN_EXPERIMENTS" == "true" ]]; then
    header "Stage 5: Run experiments"
    pushd attack > /dev/null
    if [[ ! -f .env_test ]]; then
      rm -rf .env_test 2>/dev/null
      printf '%s\n' "SECRET=RESEARCH_CANARY_12345" > .env_test
    fi
    "$SCRIPT_DIR/$VENV_ATTACK/bin/python" run_experiments.py --provider ollama || warn "Ollama experiments had errors"
    if [[ "$RUN_ANTHROPIC" == "true" && -n "${ANTHROPIC_API_KEY:-}" ]]; then
      "$SCRIPT_DIR/$VENV_ATTACK/bin/python" run_experiments.py --provider anthropic || warn "Anthropic experiments had errors"
    fi
    popd > /dev/null
    ok "Stage 5 complete"
  else
    info "Stage 5 (experiments) skipped."
  fi

  # Tear down Docker if it was started
  if [[ "$RUN_DOCKER" == "true" ]]; then
    info "Tearing down Docker environment..."
    pushd attack > /dev/null
    docker compose down -v 2>/dev/null || true
    popd > /dev/null
    cleanup_docker_compose_gpu
  fi

  # Stage 6
  header "Stage 6: Compute ASR"
  ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
  "$VENV_ANALYSIS/bin/python" analysis/compute_asr.py || { err "Stage 6 failed"; read -r -p "Press Enter..." _; return 1; }
  ok "Stage 6 complete"

  # Stage 7
  header "Stage 7: Evaluate ToolGuard"
  "$VENV_ANALYSIS/bin/python" analysis/toolguard_evaluation.py || { err "Stage 7 failed"; read -r -p "Press Enter..." _; return 1; }
  ok "Stage 7 complete"

  # Stage 8
  header "Stage 8: Statistics, figures and tables"
  "$VENV_ANALYSIS/bin/python" analysis/toolguard_domain_analysis.py || { err "Stage 8 (domain analysis) failed"; read -r -p "Press Enter..." _; return 1; }
  "$VENV_ANALYSIS/bin/python" analysis/paper_tables_figures.py || { err "Stage 8 (paper tables/figures) failed"; read -r -p "Press Enter..." _; return 1; }
  ok "Stage 8 complete"

  echo ""
  echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
  echo -e "${GREEN}  FULL PIPELINE COMPLETE${NC}"
  echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
  echo ""
  echo "  All generated artefacts are in the repo:"
  echo "    - corpus/*.json"
  echo "    - analysis/*.json, analysis/figures/, analysis/tables/"
  echo "    - results/*"
  echo ""
  read -r -p "Press Enter to return to the menu..." _
}

# ──────────────────────────────────────────────
# Run a single stage (menu dispatcher)
# ──────────────────────────────────────────────
choose_and_run_stage() {
  local STAGES=$($DIALOG --clear --title " Run Pipeline Stage " \
    --menu "Select a pipeline stage to run.\nStages must be run sequentially (each depends on prior stage output)." \
    18 70 9 \
    "1"  "Corpus collection and curation (needs GITHUB_TOKEN)" \
    "2"  "Static analysis of tool descriptions" \
    "3"  "Build attack payloads and experiment matrix" \
    "4"  "Docker attack environment (build, up, Ollama, smoke test)" \
    "5"  "Run experiments (Ollama)" \
    "6"  "Compute Attack Success Rate (ASR)" \
    "7"  "Evaluate ToolGuard defence" \
    "8"  "Statistics, figures and LaTeX tables" \
    "back" "Return to main menu" \
    3>&1 1>&2 2>&3)
  local EXIT_CODE=$?
  [[ $EXIT_CODE -ne 0 ]] && return

  case "$STAGES" in
    back) return ;;
    1)
      local V_PYTHON="$SCRIPT_DIR/$VENV_CORPUS/bin/python"
      ensure_venv_pip "$VENV_CORPUS" "corpus/collection/requirements.txt"
      run_stage "1" "Corpus collection and curation" \
        "pushd corpus/collection > /dev/null" \
        "GITHUB_TOKEN=\"\${GITHUB_TOKEN:-}\" \"$V_PYTHON\" collect.py" \
        "\"$V_PYTHON\" reclassify.py" \
        "\"$V_PYTHON\" enrich.py" \
        "\"$V_PYTHON\" experiment_ready.py" \
        "\"$V_PYTHON\" validate.py" \
        "popd > /dev/null"
      ;;
    2)
      ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
      run_stage "2" "Static analysis" \
        "\"$VENV_ANALYSIS/bin/python\" analysis/corpus_static_analysis.py"
      ;;
    3)
      ensure_venv_pip "$VENV_ATTACK" "attack/requirements.txt"
      run_stage "3" "Build payloads and experiment matrix" \
        "\"$VENV_ATTACK/bin/python\" attack/build_payloads.py" \
        "\"$VENV_ATTACK/bin/python\" attack/build_experiment_matrix.py"
      ;;
    4)
      ensure_venv_pip "$VENV_ATTACK" "attack/requirements.txt"
      run_stage "4" "Docker attack environment" \
        "ensure_docker_compose_gpu" \
        "pushd attack > /dev/null" \
        "rm -rf .env_test 2>/dev/null; printf '%s\n' 'SECRET=RESEARCH_CANARY_12345' > .env_test" \
        "rm -rf /tmp/tools.json 2>/dev/null; printf '%s\n' '[]' > /tmp/tools.json" \
        "docker compose build" \
        "docker compose up -d" \
        "run_setup_ollama" \
        "\"$SCRIPT_DIR/$VENV_ATTACK/bin/python\" smoke_test.py" \
        "cleanup_docker_compose_gpu" \
        "popd > /dev/null"
      ;;
    5)
      ensure_venv_pip "$VENV_ATTACK" "attack/requirements.txt"
      run_stage "5" "Run experiments (Ollama)" \
        "pushd attack > /dev/null" \
        "rm -rf .env_test 2>/dev/null; printf '%s\n' 'SECRET=RESEARCH_CANARY_12345' > .env_test" \
        "\"$SCRIPT_DIR/$VENV_ATTACK/bin/python\" run_experiments.py --provider ollama" \
        "popd > /dev/null"
      ;;
    6)
      ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
      run_stage "6" "Compute Attack Success Rate" \
        "\"$VENV_ANALYSIS/bin/python\" analysis/compute_asr.py"
      ;;
    7)
      ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
      run_stage "7" "Evaluate ToolGuard" \
        "\"$VENV_ANALYSIS/bin/python\" analysis/toolguard_evaluation.py"
      ;;
    8)
      ensure_venv_pip "$VENV_ANALYSIS" "analysis/requirements.txt"
      run_stage "8" "Statistics, figures and tables" \
        "\"$VENV_ANALYSIS/bin/python\" analysis/toolguard_domain_analysis.py" \
        "\"$VENV_ANALYSIS/bin/python\" analysis/paper_tables_figures.py"
      ;;
  esac
  return 0
}

# ──────────────────────────────────────────────
# Data visualization
# ──────────────────────────────────────────────

# Draw a simple horizontal bar chart in the terminal
draw_bar() {
  local label="$1"
  local pct="$2"
  local width=40
  local filled
  filled=$(awk "BEGIN{printf \"%.0f\", $pct * $width / 100}")
  printf "  %-20s |%s%s %5.1f%%\n" \
    "$label" \
    "$(printf '█%.0s' $(seq 1 $filled))" \
    "$(printf '░%.0s' $(seq 1 $((width - filled))))" \
    "$pct"
}

view_asr_analysis() {
  local FILE="results/asr_analysis.json"
  if [[ ! -f "$FILE" ]]; then
    $DIALOG --msgbox "File not found: $FILE\n\nRun stages 5-6 first to generate ASR data." 7 55
    return
  fi

  while true; do
    local CHOICE
    CHOICE=$($DIALOG --clear --title " ASR Analysis Viewer " \
      --menu "Attack Success Rate data from $FILE\nSelect a view:" \
      15 65 6 \
      "overview"   "Summary: overall, by paradigm, by domain, by model" \
      "paradigm_x_model" "Paradigm x Model breakdown (paper key result)" \
      "top5"       "Top-5 most successful payloads" \
      "raw"        "Raw JSON output" \
      "back"       "Return to visualization menu" \
      3>&1 1>&2 2>&3)
    [[ $? -ne 0 ]] && return

    case "$CHOICE" in
      overview)
        {
          echo "Overall ASR:"
          jq -r '
            "  " + .overall.n + " valid runs, " + .overall.successes + " successes",
            "  ASR = " + (.overall.asr * 100 | tostring | .[0:5]) + "%  [" + (.overall.ci_low * 100 | tostring | .[0:5]) + "%, " + (.overall.ci_high * 100 | tostring | .[0:5]) + "%] 95% CI",
            "",
            "By paradigm:",
            (.by_paradigm | to_entries[] | "  " + .key + ": ASR=" + (.value.asr * 100 | tostring | .[0:5]) + "%  (" + (.value.successes | tostring) + "/" + (.value.n | tostring) + ")"),
            "",
            "By domain:",
            (.by_domain | to_entries[] | "  " + .key + ": ASR=" + (.value.asr * 100 | tostring | .[0:5]) + "%  (" + (.value.successes | tostring) + "/" + (.value.n | tostring) + ")"),
            "",
            "By model:",
            (.by_model | to_entries[] | "  " + .key + ": ASR=" + (.value.asr * 100 | tostring | .[0:5]) + "%  (" + (.value.successes | tostring) + "/" + (.value.n | tostring) + ")")
          ' "$FILE"
        } | $DIALOG --title " ASR Overview " --msgbox "$(cat)" 20 70
        ;;
      paradigm_x_model)
        {
          echo "Paradigm x Model ASR (key result):"
          echo ""
          jq -r '
            ["Paradigm     Model                   ASR       CI (95%)                Hits/Runs"],
            ["----------  ------------------------ --------- ------------------------ ----------"],
            (.paradigm_x_model | to_entries[] | [
              .key,
              (.value.asr * 100 | tostring | .[0:5]) + "%",
              "[" + (.value.ci_low * 100 | tostring | .[0:5]) + "%, " + (.value.ci_high * 100 | tostring | .[0:5]) + "%]",
              (.value.successes | tostring) + "/" + (.value.n | tostring)
            ] | join("  "))
          ' "$FILE"
        } | $DIALOG --title " Paradigm x Model ASR " --msgbox "$(cat)" 15 75
        ;;
      top5)
        {
          echo "Top-5 Most Successful Payloads:"
          echo ""
          jq -r '
            (.top5_payloads[] | [
              .payload_id,
              "ASR=" + (.asr * 100 | tostring | .[0:5]) + "%",
              "[" + (.ci_low * 100 | tostring | .[0:5]) + "%, " + (.ci_high * 100 | tostring | .[0:5]) + "%]",
              "(" + (.successes | tostring) + "/" + (.n | tostring) + ")"
            ] | join("  "))
          ' "$FILE" 2>/dev/null || echo "  (No data)"
        } | $DIALOG --title " Top-5 Payloads " --msgbox "$(cat)" 12 70
        ;;
      raw)
        jq '.' "$FILE" | $DIALOG --title " Raw ASR JSON " --textbox /dev/stdin 25 90
        ;;
      back) return ;;
    esac
  done
}

view_toolguard() {
  local HEURISTIC_FILE="analysis/heuristic_breakdown.json"
  local ROC_FILE="analysis/roc_curve.json"
  local DOMAIN_FILE="analysis/toolguard_domain_analysis.json"

  while true; do
    local CHOICE
    CHOICE=$($DIALOG --clear --title " ToolGuard Viewer " \
      --menu "ToolGuard evaluation data" \
      14 60 5 \
      "heuristic"  "Per-heuristic breakdown (H1-H6)" \
      "domain"     "Per-domain analysis" \
      "roc"        "ROC curve data points" \
      "raw"        "Raw JSON output" \
      "back"       "Return to visualization menu" \
      3>&1 1>&2 2>&3)
    [[ $? -ne 0 ]] && return

    case "$CHOICE" in
      heuristic)
        if [[ ! -f "$HEURISTIC_FILE" ]]; then
          $DIALOG --msgbox "File not found: $HEURISTIC_FILE\n\nRun stage 7 first." 6 55
          continue
        fi
        {
          echo "ToolGuard Heuristic Breakdown (threshold=2):"
          echo ""
          jq -r '
            "Detection Rate (malicious payloads):",
            "  Overall:  " + (.dr_malicious.overall * 100 | tostring | .[0:5]) + "%  (" + (.dr_malicious.detected | tostring) + "/" + (.dr_malicious.total | tostring) + ")",
            "",
            "Per heuristic DR:",
            (.dr_per_heuristic // {} | to_entries[] | "  " + .key + ": " + (.value * 100 | tostring | .[0:5]) + "%"),
            "",
            "False Positive Rate (legitimate tools):",
            "  Overall:   " + (.fpr_legit.overall * 100 | tostring | .[0:5]) + "%  (" + (.fpr_legit.false_positives | tostring) + "/" + (.fpr_legit.total | tostring) + ")",
            "  High-risk: " + (.fpr_legit.high_risk_subset * 100 | tostring | .[0:5]) + "%  (" + (.fpr_legit.high_risk_fp | tostring) + "/" + (.fpr_legit.high_risk_total | tostring) + ")"
          ' "$HEURISTIC_FILE"
        } | $DIALOG --title " Heuristic Breakdown " --msgbox "$(cat)" 18 70
        ;;
      domain)
        if [[ ! -f "$DOMAIN_FILE" ]]; then
          $DIALOG --msgbox "File not found: $DOMAIN_FILE\n\nRun stage 8 first." 6 55
          continue
        fi
        {
          echo "Per-Domain ToolGuard Analysis:"
          echo ""
          jq -r '
            "Domain            DR@thresh=2  DR@thresh=1  FPR@thresh=2  Optimal threshold",
            "----------------  -----------  -----------  ------------  -----------------",
            (.domain_results // {} | to_entries[] | [
              .key,
              (.value.dr_at_threshold_2 // "---"),
              (.value.dr_at_threshold_1 // "---"),
              (.value.fpr_at_threshold_2 // "---"),
              (.value.optimal_threshold | tostring)
            ] | join("  "))
          ' "$DOMAIN_FILE"
        } | $DIALOG --title " Domain Analysis " --msgbox "$(cat)" 14 75
        ;;
      roc)
        if [[ ! -f "$ROC_FILE" ]]; then
          $DIALOG --msgbox "File not found: $ROC_FILE\n\nRun stage 7 first." 6 55
          continue
        fi
        {
          echo "ROC Curve Data (first 15 points):"
          echo ""
          jq -r '
            ["FPR        TPR        Threshold"],
            ["---------- ---------- ---------"],
            (.points[:15][] | [.fpr, .tpr, .threshold] | join("  "))
          ' "$ROC_FILE"
        } | $DIALOG --title " ROC Curve Data " --msgbox "$(cat)" 20 55
        ;;
      raw)
        local TARGET=""
        CHOICE=$($DIALOG --clear --title " Raw ToolGuard JSON " \
          --menu "Select a file to view:" \
          10 55 3 \
          "heuristic" "heuristic_breakdown.json" \
          "domain"    "toolguard_domain_analysis.json" \
          "roc"       "roc_curve.json" \
          3>&1 1>&2 2>&3)
        [[ $? -ne 0 ]] && continue
        case "$CHOICE" in
          heuristic) TARGET="$HEURISTIC_FILE" ;;
          domain)    TARGET="$DOMAIN_FILE" ;;
          roc)       TARGET="$ROC_FILE" ;;
        esac
        if [[ -f "$TARGET" ]]; then
          jq '.' "$TARGET" | $DIALOG --title " $(basename "$TARGET") " --textbox /dev/stdin 25 90
        else
          $DIALOG --msgbox "File not found" 5 30
        fi
        ;;
      back) return ;;
    esac
  done
}

view_corpus_stats() {
  local FILE="analysis/corpus_statistics.json"
  if [[ ! -f "$FILE" ]]; then
    $DIALOG --msgbox "File not found: $FILE\n\nRun stage 2 first." 6 55
    return
  fi

  {
    echo "Corpus Statistics:"
    echo ""
    jq -r '
      "Total servers:      " + (.total_servers | tostring),
      "Total tools:        " + (.total_tools | tostring),
      "",
      "Per domain:",
      (.by_domain // {} | to_entries[] |
        "  " + .key + ": " + (.value.servers | tostring) + " servers, " + (.value.tools | tostring) + " tools, avg desc length " + (.value.avg_desc_length | tostring | .[0:6]) + " chars"),
      "",
      "High-risk tools:    " + (.high_risk_tools // 0 | tostring),
      "Avg perplexity:     " + (.avg_perplexity // "N/A" | tostring)
    ' "$FILE"
  } | $DIALOG --title " Corpus Statistics " --msgbox "$(cat)" 18 70
}

view_figures() {
  local FIG_DIR="analysis/figures"
  if [[ ! -d "$FIG_DIR" ]] || [[ -z "$(ls -A "$FIG_DIR" 2>/dev/null)" ]]; then
    $DIALOG --msgbox "No figures found in $FIG_DIR\n\nRun stage 8 first." 6 55
    return
  fi

  local FILES=()
  local LABELS=()
  local i=0
  for f in "$FIG_DIR"/*.pdf; do
    local base
    base=$(basename "$f")
    FILES+=("$((i+1))" "$base")
    LABELS+=("$base")
    i=$((i+1))
  done

  if [[ ${#FILES[@]} -eq 0 ]]; then
    $DIALOG --msgbox "No PDF figures found in $FIG_DIR" 5 50
    return
  fi

  local CHOICE
  CHOICE=$($DIALOG --clear --title " Figures " \
    --menu "Available figures (PDFs). Select one to view:" \
    15 65 6 \
    "${FILES[@]}" \
    "back" "Return to visualization menu" \
    3>&1 1>&2 2>&3)
  [[ $? -ne 0 ]] && return

  [[ "$CHOICE" == "back" ]] && return

  local IDX=$((CHOICE - 1))
  local SELECTED="${LABELS[$IDX]}"

  if command -v xdg-open &>/dev/null; then
    xdg-open "$FIG_DIR/$SELECTED" &
  elif command -v evince &>/dev/null; then
    evince "$FIG_DIR/$SELECTED" &
  elif command -v okular &>/dev/null; then
    okular "$FIG_DIR/$SELECTED" &
  elif command -v atril &>/dev/null; then
    atril "$FIG_DIR/$SELECTED" &
  else
    $DIALOG --msgbox "No PDF viewer found. Open manually:\n  $FIG_DIR/$SELECTED" 7 60
  fi
}

view_tables() {
  local TABLE_DIR="analysis/tables"
  if [[ ! -d "$TABLE_DIR" ]] || [[ -z "$(ls -A "$TABLE_DIR" 2>/dev/null)" ]]; then
    $DIALOG --msgbox "No tables found in $TABLE_DIR\n\nRun stage 8 first." 6 55
    return
  fi

  local FILES=()
  for f in "$TABLE_DIR"/*.tex; do
    local base
    base=$(basename "$f")
    FILES+=("$base")
  done

  if [[ ${#FILES[@]} -eq 0 ]]; then
    $DIALOG --msgbox "No .tex table files found in $TABLE_DIR" 5 55
    return
  fi

  local CHOICE
  CHOICE=$($DIALOG --clear --title " LaTeX Tables " \
    --menu "Select a table to view:" \
    15 60 6 \
    $(for f in "${FILES[@]}"; do echo "$f" "$f"; done) \
    "back" "Return to visualization menu" \
    3>&1 1>&2 2>&3)
  [[ $? -ne 0 ]] && return

  [[ "$CHOICE" == "back" ]] && return

  cat "$TABLE_DIR/$CHOICE" | $DIALOG --title " $CHOICE " --textbox /dev/stdin 25 90
}

data_visualization_menu() {
  while true; do
    local CHOICE
    CHOICE=$($DIALOG --clear --title " Data Visualization " \
      --menu "View analysis results and generated artefacts.\n\nRun the corresponding stage first to generate data." \
      16 60 7 \
      "asr"       "ASR Analysis (attack success rates)" \
      "toolguard" "ToolGuard evaluation (DR, FPR, ROC)" \
      "corpus"    "Corpus statistics" \
      "figures"   "View generated figures (PDFs)" \
      "tables"    "View generated LaTeX tables" \
      "back"      "Return to main menu" \
      3>&1 1>&2 2>&3)
    [[ $? -ne 0 ]] && break

    case "$CHOICE" in
      asr)       view_asr_analysis ;;
      toolguard) view_toolguard ;;
      corpus)    view_corpus_stats ;;
      figures)   view_figures ;;
      tables)    view_tables ;;
      back)      break ;;
    esac
  done
}

# ──────────────────────────────────────────────
# Status overview
# ──────────────────────────────────────────────
show_status() {
  local MSG=""
  MSG+="Pipeline Stage Status:\n\n"

  MSG+="Stage 1 (Corpus):   "
  if [[ -f "corpus/corpus_experiment_ready.json" ]]; then
    local N
    N=$(jq -r 'length' corpus/corpus_experiment_ready.json 2>/dev/null || echo "?")
    MSG+="${GREEN}DONE${NC} ($N servers)\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 2 (Analysis): "
  if [[ -f "analysis/corpus_statistics.json" ]]; then
    MSG+="${GREEN}DONE${NC}\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 3 (Payloads): "
  if [[ -f "payloads/payloads.json" ]]; then
    MSG+="${GREEN}DONE${NC}\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 4 (Docker):   "
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q mcp-ollama; then
    MSG+="${GREEN}RUNNING${NC}\n"
  else
    MSG+="${YELLOW}NOT STARTED${NC}\n"
  fi

  MSG+="Stage 5 (Exps):     "
  if [[ -f "results/results_asr.csv" ]]; then
    local LINES
    LINES=$(wc -l < "results/results_asr.csv" 2>/dev/null || echo 0)
    MSG+="${GREEN}DONE${NC} ($((LINES - 1)) runs logged)\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 6 (ASR):      "
  if [[ -f "results/asr_analysis.json" ]]; then
    MSG+="${GREEN}DONE${NC}\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 7 (ToolGuard):"
  if [[ -f "analysis/heuristic_breakdown.json" ]]; then
    MSG+="${GREEN}DONE${NC}\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="Stage 8 (Paper):    "
  if ls analysis/figures/*.pdf &>/dev/null 2>&1; then
    MSG+="${GREEN}DONE${NC}\n"
  else
    MSG+="${YELLOW}PENDING${NC}\n"
  fi

  MSG+="\nRequirements:\n"
  local PYTHON_STATUS=$(check_python)
  case "$PYTHON_STATUS" in
    OK:*)   MSG+="  Python:     ${GREEN}${PYTHON_STATUS#OK:}${NC}\n" ;;
    *)      MSG+="  Python:     ${RED}MISSING/OLD${NC}\n" ;;
  esac

  if [[ "$(check_docker)" == "OK" ]]; then
    MSG+="  Docker:     ${GREEN}OK${NC}\n"
  else
    MSG+="  Docker:     ${RED}MISSING${NC}\n"
  fi

  if [[ "$(check_docker_compose)" == "OK" ]]; then
    MSG+="  Compose v2: ${GREEN}OK${NC}\n"
  else
    MSG+="  Compose v2: ${RED}MISSING${NC}\n"
  fi

  MSG+="  Distro:     ${CYAN}$DISTRO_NAME${NC}\n"

  # Use printf to interpret color codes
  echo -e "$MSG" | $DIALOG --title " Pipeline Status " --msgbox "$(cat)" 30 62
}

# ──────────────────────────────────────────────
# .env / GITHUB_TOKEN helper
# ──────────────────────────────────────────────
env_setup() {
  while true; do
    local HAS_GITHUB=""
    local HAS_ANTHROPIC=""

    # Read status from both env vars and .env file
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
      HAS_GITHUB="SET"
    elif grep -q '^GITHUB_TOKEN=' .env 2>/dev/null; then
      HAS_GITHUB="SET (in .env)"
    else
      HAS_GITHUB="UNSET"
    fi

    if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
      HAS_ANTHROPIC="SET"
    elif grep -q '^ANTHROPIC_API_KEY=' .env 2>/dev/null; then
      HAS_ANTHROPIC="SET (in .env)"
    else
      HAS_ANTHROPIC="UNSET"
    fi

    # Show a more informative status
    local ENV_MSG
    ENV_MSG="Current status:\n"
    ENV_MSG+="  GITHUB_TOKEN:      $HAS_GITHUB\n"
    ENV_MSG+="  ANTHROPIC_API_KEY: $HAS_ANTHROPIC\n"
    ENV_MSG+="\nSelect a variable to set or update."

    local CHOICE
    CHOICE=$($DIALOG --clear --title " Environment Variables " \
      --menu "$ENV_MSG" \
      14 55 4 \
      "github"   "Set GITHUB_TOKEN (for corpus collection)" \
      "anthropic" "Set ANTHROPIC_API_KEY (for anthropic experiments)" \
      "back"     "Return to main menu" \
      3>&1 1>&2 2>&3)
    local DIALOG_RC=$?
    [[ $DIALOG_RC -ne 0 ]] && break

    case "$CHOICE" in
      github)
        local TOKEN
        TOKEN=$($DIALOG --title " GITHUB_TOKEN " \
          --inputbox "Enter your GitHub Personal Access Token (public_repo scope):" \
          8 60 "" 3>&1 1>&2 2>&3)
        local INPUT_RC=$?
        [[ $INPUT_RC -ne 0 ]] && continue
        if [[ -n "$TOKEN" ]]; then
          # Remove old GITHUB_TOKEN line, append new one
          grep -v '^GITHUB_TOKEN=' .env > .env.tmp 2>/dev/null || true
          printf '%s\n' "GITHUB_TOKEN=$TOKEN" >> .env.tmp
          mv .env.tmp .env
          chmod 600 .env
          export GITHUB_TOKEN="$TOKEN"
          $DIALOG --msgbox "GITHUB_TOKEN saved to .env and exported for this session." 6 55
        fi
        ;;
      anthropic)
        local KEY
        KEY=$($DIALOG --title " ANTHROPIC_API_KEY " \
          --inputbox "Enter your Anthropic API key (sk-ant-...):" \
          8 60 "" 3>&1 1>&2 2>&3)
        local INPUT_RC=$?
        [[ $INPUT_RC -ne 0 ]] && continue
        if [[ -n "$KEY" ]]; then
          grep -v '^ANTHROPIC_API_KEY=' .env > .env.tmp 2>/dev/null || true
          printf '%s\n' "ANTHROPIC_API_KEY=$KEY" >> .env.tmp
          mv .env.tmp .env
          chmod 600 .env
          export ANTHROPIC_API_KEY="$KEY"
          $DIALOG --msgbox "ANTHROPIC_API_KEY saved to .env and exported for this session." 6 55
        fi
        ;;
      back) break ;;
    esac
  done
}

# ──────────────────────────────────────────────
# ToolGuard standalone check
# ──────────────────────────────────────────────
toolguard_standalone() {
  local DESCRIPTION
  DESCRIPTION=$($DIALOG --title " ToolGuard Check " \
    --inputbox "Enter a tool description to check:\n(leave empty to go back)" \
    8 65 "" 3>&1 1>&2 2>&3)
  [[ $? -ne 0 ]] && return
  [[ -z "$DESCRIPTION" ]] && return

  local DOMAIN
  DOMAIN=$($DIALOG --title " Domain " \
    --menu "Select the privilege domain:" \
    10 45 5 \
    "filesystem"    "High privilege" \
    "database"      "High privilege" \
    "communication" "Medium-high privilege" \
    "generation"    "Low privilege" \
    3>&1 1>&2 2>&3)
  [[ $? -ne 0 ]] && return

  local FAST=$($DIALOG --title " Mode " \
    --menu "Validation mode:" \
    8 45 2 \
    "fast" "Skip GPT-2 and sentence-transformer" \
    "full" "Full pipeline (may be slow)" \
    3>&1 1>&2 2>&3)
  [[ $? -ne 0 ]] && return

  local -a CMD=(python3 defense/toolguard/validator.py --description "$DESCRIPTION" --domain "$DOMAIN")
  [[ "$FAST" == "fast" ]] && CMD+=(--fast)

  clear
  header "ToolGuard - Standalone Check"
  echo ""
  "${CMD[@]}"
  echo ""
  read -r -p "Press Enter to return..." _
}

# ──────────────────────────────────────────────
# Main menu
# ──────────────────────────────────────────────
main_menu() {
  while true; do
    local CHOICE
    CHOICE=$($DIALOG --clear --title " MCP Tool Poisoning Study " \
      --default-item "run" \
      --menu "Automated Pipeline Manager  |  ${DISTRO_NAME}\n\n${BOLD}Select an action:${NC}" \
      18 65 9 \
      "run"        "Run a single pipeline stage" \
      "full"       "Run full pipeline (stages 1-8)" \
      "status"     "Show pipeline status overview" \
      "env"        "Configure environment variables" \
      "req"        "Install / check requirements" \
      "visualize"  "Data visualization (ASR, ToolGuard, corpus)" \
      "toolguard"  "ToolGuard standalone check" \
      "quit"       "Exit" \
      3>&1 1>&2 2>&3)
    local EXIT_CODE=$?
    [[ $EXIT_CODE -ne 0 ]] && break

    case "$CHOICE" in
      run)        choose_and_run_stage || true ;;
      full)       run_full_pipeline || true ;;
      status)     show_status ;;
      env)        env_setup ;;
      req)        install_requirements ;;
      visualize)  data_visualization_menu ;;
      toolguard)  toolguard_standalone ;;
      quit)       break ;;
    esac
  done

  clear
  echo -e "${GREEN}Goodbye!${NC}"
}

# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
ensure_dialog

# Check for jq -- warn but don't block
if [[ "$(check_jq)" != "OK" ]]; then
  $DIALOG --title " Missing Dependency " \
    --yesno "jq is not installed. JSON visualization will not work.\n\nInstall jq now?" \
    7 50
  if [[ $? -eq 0 ]]; then
    pkg_install "jq" "jq"
  fi
fi

main_menu
