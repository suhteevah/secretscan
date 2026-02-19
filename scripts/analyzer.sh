#!/usr/bin/env bash
# SecretScan -- Core Analysis Engine
# Provides: file discovery, pattern scanning, entropy analysis, .gitignore-aware scanning,
#           allowlist support, score calculation, grades, SARIF output, report generation,
#           baseline management, policy enforcement, and hook integration.
#
# This file is sourced by secretscan.sh and by the lefthook pre-commit hook.
# Requires patterns.sh to be sourced first.

set -euo pipefail

# --- Colors (safe to re-declare; sourcing scripts may set these) --------------

RED="${RED:-\033[0;31m}"
GREEN="${GREEN:-\033[0;32m}"
YELLOW="${YELLOW:-\033[1;33m}"
BLUE="${BLUE:-\033[0;34m}"
CYAN="${CYAN:-\033[0;36m}"
MAGENTA="${MAGENTA:-\033[0;35m}"
BOLD="${BOLD:-\033[1m}"
DIM="${DIM:-\033[2m}"
NC="${NC:-\033[0m}"

SCRIPT_DIR="${SCRIPT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
SKILL_DIR="${SKILL_DIR:-$(dirname "$SCRIPT_DIR")}"
SECRETSCAN_VERSION="${VERSION:-1.0.0}"

OPENCLAW_CONFIG="${HOME}/.openclaw/openclaw.json"

# Global findings array
declare -a FINDINGS=()

# ============================================================================
# File Discovery
# ============================================================================

# Check if a file should be skipped (binary, generated, vendor, etc.)
should_skip_file() {
  local filepath="$1"
  local basename_f
  basename_f=$(basename "$filepath")
  local basename_lower
  basename_lower=$(echo "$basename_f" | tr '[:upper:]' '[:lower:]')
  local ext="${basename_lower##*.}"

  # Skip binary/image/compiled file extensions
  case "$ext" in
    png|jpg|jpeg|gif|bmp|ico|svg|webp|mp3|mp4|avi|mov|mkv|wav|flac|ogg) return 0 ;;
    zip|tar|gz|bz2|xz|7z|rar|tgz) return 0 ;;
    exe|dll|so|dylib|o|a|class|pyc|pyo|wasm) return 0 ;;
    woff|woff2|ttf|eot|otf) return 0 ;;
    pdf|doc|docx|xls|xlsx|ppt|pptx) return 0 ;;
    lock) return 0 ;;  # package-lock.json, yarn.lock, etc.
    map) return 0 ;;   # source maps
  esac

  # Skip minified files
  case "$basename_lower" in
    *.min.js|*.min.css|*.min.mjs) return 0 ;;
    *.bundle.js|*.chunk.js) return 0 ;;
  esac

  # Skip known non-source files
  case "$basename_lower" in
    package-lock.json|yarn.lock|pnpm-lock.yaml|composer.lock|gemfile.lock|cargo.lock|poetry.lock) return 0 ;;
    .ds_store|thumbs.db|desktop.ini) return 0 ;;
  esac

  return 1
}

# Check if a path is in a directory that should be skipped
is_excluded_dir() {
  local filepath="$1"

  case "$filepath" in
    */.git/*|*/.git) return 0 ;;
    */node_modules/*|*/node_modules) return 0 ;;
    */vendor/*|*/vendor) return 0 ;;
    */.next/*|*/.next) return 0 ;;
    */dist/*|*/dist) return 0 ;;
    */build/*|*/build) return 0 ;;
    */coverage/*|*/coverage) return 0 ;;
    */__pycache__/*|*/__pycache__) return 0 ;;
    */.venv/*|*/.venv) return 0 ;;
    */venv/*|*/venv) return 0 ;;
    */.tox/*|*/.tox) return 0 ;;
    */.eggs/*|*/.eggs) return 0 ;;
    */.terraform/*|*/.terraform) return 0 ;;
    */.cache/*|*/.cache) return 0 ;;
  esac

  return 1
}

# Check if a file is ignored by .gitignore
is_gitignored() {
  local filepath="$1"

  if command -v git &>/dev/null; then
    if git rev-parse --git-dir &>/dev/null 2>&1; then
      if git check-ignore -q "$filepath" 2>/dev/null; then
        return 0
      fi
    fi
  fi

  return 1
}

# Find all scannable files in a directory tree
find_scannable_files() {
  local search_dir="$1"
  local -n _result_files="$2"
  _result_files=()

  if [[ -f "$search_dir" ]]; then
    if ! should_skip_file "$search_dir"; then
      _result_files+=("$search_dir")
    fi
    return 0
  fi

  while IFS= read -r -d '' file; do
    # Skip excluded directories
    is_excluded_dir "$file" && continue

    # Skip binary/generated files
    should_skip_file "$file" && continue

    # Skip gitignored files
    is_gitignored "$file" && continue

    _result_files+=("$file")
  done < <(find "$search_dir" -maxdepth 10 \
    \( -name ".git" -o -name "node_modules" -o -name "vendor" -o -name ".next" \
       -o -name "dist" -o -name "build" -o -name "coverage" -o -name "__pycache__" \
       -o -name ".venv" -o -name "venv" -o -name ".tox" -o -name ".terraform" \
       -o -name ".cache" \) -prune -o \
    -type f -print0 2>/dev/null)
}

# ============================================================================
# Allowlist Support
# ============================================================================

# Load allowlist patterns from .secretscan-allowlist file
declare -a ALLOWLIST_PATTERNS=()

load_allowlist() {
  local search_dir="${1:-.}"
  ALLOWLIST_PATTERNS=()

  local allowlist_file=""

  # Check for allowlist in the scan directory
  if [[ -f "$search_dir/.secretscan-allowlist" ]]; then
    allowlist_file="$search_dir/.secretscan-allowlist"
  fi

  # Check git repo root
  if [[ -z "$allowlist_file" ]] && command -v git &>/dev/null; then
    local repo_root
    repo_root=$(git rev-parse --show-toplevel 2>/dev/null || echo "")
    if [[ -n "$repo_root" && -f "$repo_root/.secretscan-allowlist" ]]; then
      allowlist_file="$repo_root/.secretscan-allowlist"
    fi
  fi

  # Read from openclaw.json config
  local config_allowlist=""
  if [[ -f "$OPENCLAW_CONFIG" ]]; then
    if command -v python3 &>/dev/null; then
      config_allowlist=$(python3 -c "
import json
try:
    with open('$OPENCLAW_CONFIG') as f:
        cfg = json.load(f)
    af = cfg.get('skills', {}).get('entries', {}).get('secretscan', {}).get('config', {}).get('allowlistFile', '')
    print(af)
except: pass
" 2>/dev/null)
    fi

    if [[ -n "$config_allowlist" && -f "$search_dir/$config_allowlist" ]]; then
      allowlist_file="$search_dir/$config_allowlist"
    fi
  fi

  if [[ -n "$allowlist_file" && -f "$allowlist_file" ]]; then
    while IFS= read -r line; do
      # Skip empty lines and comments
      [[ -z "$line" || "$line" == \#* ]] && continue
      ALLOWLIST_PATTERNS+=("$line")
    done < "$allowlist_file"
  fi
}

# Check if a finding is allowlisted
is_allowlisted() {
  local finding="$1"

  for pattern in "${ALLOWLIST_PATTERNS[@]}"; do
    if echo "$finding" | grep -qF "$pattern" 2>/dev/null; then
      return 0
    fi
  done

  return 1
}

# ============================================================================
# Baseline Support
# ============================================================================

declare -a BASELINE_HASHES=()

load_baseline() {
  local search_dir="${1:-.}"
  BASELINE_HASHES=()

  local baseline_file=""

  if [[ -f "$search_dir/.secretscan-baseline.json" ]]; then
    baseline_file="$search_dir/.secretscan-baseline.json"
  fi

  if [[ -z "$baseline_file" ]] && command -v git &>/dev/null; then
    local repo_root
    repo_root=$(git rev-parse --show-toplevel 2>/dev/null || echo "")
    if [[ -n "$repo_root" && -f "$repo_root/.secretscan-baseline.json" ]]; then
      baseline_file="$repo_root/.secretscan-baseline.json"
    fi
  fi

  if [[ -n "$baseline_file" && -f "$baseline_file" ]]; then
    if command -v python3 &>/dev/null; then
      while IFS= read -r hash; do
        [[ -n "$hash" ]] && BASELINE_HASHES+=("$hash")
      done < <(python3 -c "
import json
try:
    with open('$baseline_file') as f:
        data = json.load(f)
    for h in data.get('hashes', []):
        print(h)
except: pass
" 2>/dev/null)
    fi
  fi
}

# Compute a simple hash for a finding (file + line + check_id)
finding_hash() {
  local finding="$1"
  local file line severity check_id
  IFS='|' read -r file line severity check_id _ _ _ <<< "$finding"
  echo "${file}:${line}:${check_id}" | md5sum 2>/dev/null | cut -d' ' -f1 || \
  echo "${file}:${line}:${check_id}" | openssl md5 2>/dev/null | awk '{print $NF}' || \
  echo "${file}:${line}:${check_id}"
}

is_baselined() {
  local finding="$1"
  local hash
  hash=$(finding_hash "$finding")

  for baseline_hash in "${BASELINE_HASHES[@]}"; do
    if [[ "$hash" == "$baseline_hash" ]]; then
      return 0
    fi
  done

  return 1
}

# ============================================================================
# Pattern Scanning
# ============================================================================

# Scan a single file against all secret pattern categories.
# Appends findings to global FINDINGS array.
# Each finding: FILE|LINE|SEVERITY|CHECK_ID|DESCRIPTION|RECOMMENDATION|MATCHED_TEXT
scan_file_with_patterns() {
  local filepath="$1"

  local categories
  categories=$(get_all_secretscan_categories)

  for category in $categories; do
    local patterns_name
    patterns_name=$(get_secretscan_patterns_for_category "$category")

    if [[ -z "$patterns_name" ]]; then
      continue
    fi

    local -n _patterns_ref="$patterns_name"

    for entry in "${_patterns_ref[@]}"; do
      IFS='|' read -r regex severity check_id description recommendation <<< "$entry"

      # Skip placeholder patterns (handled by file-level checks)
      [[ "$regex" == PLACEHOLDER_* ]] && continue

      # Use grep -nE to find matches with line numbers
      local matches
      matches=$(grep -nE "$regex" "$filepath" 2>/dev/null || true)

      if [[ -n "$matches" ]]; then
        while IFS= read -r match_line; do
          [[ -z "$match_line" ]] && continue
          local line_num="${match_line%%:*}"
          local matched_text="${match_line#*:}"
          # Trim whitespace
          matched_text=$(echo "$matched_text" | sed 's/^[[:space:]]*//' | sed 's/[[:space:]]*$//')
          # Truncate long lines
          if [[ ${#matched_text} -gt 120 ]]; then
            matched_text="${matched_text:0:117}..."
          fi

          local finding="${filepath}|${line_num}|${severity}|${check_id}|${description}|${recommendation}|${matched_text}"

          # Check allowlist
          if is_allowlisted "$finding"; then
            continue
          fi

          # Check baseline
          if [[ ${#BASELINE_HASHES[@]} -gt 0 ]] && is_baselined "$finding"; then
            continue
          fi

          FINDINGS+=("$finding")
        done <<< "$matches"
      fi
    done
  done
}

# ============================================================================
# Entropy Analysis
# ============================================================================

# Calculate Shannon entropy of a string (pure bash)
# Returns entropy * 100 as integer (to avoid floating point)
calculate_entropy_int() {
  local str="$1"
  local len=${#str}

  if [[ $len -eq 0 ]]; then
    echo 0
    return
  fi

  # Count character frequencies
  declare -A freq=()
  local i
  for (( i=0; i<len; i++ )); do
    local c="${str:$i:1}"
    freq["$c"]=$(( ${freq["$c"]:-0} + 1 ))
  done

  # Calculate entropy * 100
  # H = -sum(p * log2(p)) where p = freq/len
  # We use integer arithmetic with scaling factor 10000
  local entropy_scaled=0

  for c in "${!freq[@]}"; do
    local count="${freq[$c]}"
    # p_scaled = count * 10000 / len
    local p_scaled=$(( count * 10000 / len ))

    if [[ $p_scaled -gt 0 ]]; then
      # log2 approximation using lookup table for common values
      local log2_scaled=0
      if [[ $p_scaled -ge 9000 ]]; then log2_scaled=152     # ~0.15
      elif [[ $p_scaled -ge 8000 ]]; then log2_scaled=322   # ~0.32
      elif [[ $p_scaled -ge 7000 ]]; then log2_scaled=515   # ~0.51
      elif [[ $p_scaled -ge 6000 ]]; then log2_scaled=737   # ~0.74
      elif [[ $p_scaled -ge 5000 ]]; then log2_scaled=1000  # 1.00
      elif [[ $p_scaled -ge 4000 ]]; then log2_scaled=1322  # ~1.32
      elif [[ $p_scaled -ge 3000 ]]; then log2_scaled=1737  # ~1.74
      elif [[ $p_scaled -ge 2000 ]]; then log2_scaled=2322  # ~2.32
      elif [[ $p_scaled -ge 1000 ]]; then log2_scaled=3322  # ~3.32
      elif [[ $p_scaled -ge 500 ]]; then log2_scaled=4322   # ~4.32
      elif [[ $p_scaled -ge 250 ]]; then log2_scaled=5322   # ~5.32
      elif [[ $p_scaled -ge 100 ]]; then log2_scaled=6644   # ~6.64
      else log2_scaled=7000
      fi

      # Contribution: p * log2(1/p) = (count/len) * log2_scaled / 10000
      local contribution=$(( count * log2_scaled / len ))
      entropy_scaled=$(( entropy_scaled + contribution ))
    fi
  done

  # Return entropy * 100
  echo $(( entropy_scaled / 100 ))
}

# Scan a file for high-entropy strings in assignments
scan_file_entropy() {
  local filepath="$1"
  local threshold="${2:-450}"  # Default: 4.5 * 100

  # Look for string assignments that might be secrets
  local assignment_lines
  assignment_lines=$(grep -nE '(key|token|secret|password|credential|auth|api)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/=_-]{16,}["'"'"']' "$filepath" 2>/dev/null || true)

  if [[ -z "$assignment_lines" ]]; then
    return
  fi

  while IFS= read -r match_line; do
    [[ -z "$match_line" ]] && continue
    local line_num="${match_line%%:*}"
    local rest="${match_line#*:}"

    # Extract the string value
    local str_value
    str_value=$(echo "$rest" | grep -oE '["'"'"'][A-Za-z0-9+/=_-]{16,}["'"'"']' 2>/dev/null | head -1 | tr -d "\"'" )

    if [[ -z "$str_value" || ${#str_value} -lt 16 ]]; then
      continue
    fi

    local entropy
    entropy=$(calculate_entropy_int "$str_value")

    if [[ "$entropy" -ge "$threshold" ]]; then
      local entropy_display="$((entropy / 100)).$((entropy % 100))"
      local finding="${filepath}|${line_num}|medium|EN-006|High-entropy string detected (entropy: ${entropy_display}, length: ${#str_value})|Verify whether this string is a secret; move to secure storage if so|${str_value:0:40}..."

      if is_allowlisted "$finding"; then
        continue
      fi

      if [[ ${#BASELINE_HASHES[@]} -gt 0 ]] && is_baselined "$finding"; then
        continue
      fi

      FINDINGS+=("$finding")
    fi
  done <<< "$assignment_lines"

  # Also check for long hex strings not already caught by patterns
  local hex_lines
  hex_lines=$(grep -nE '[0-9a-fA-F]{40,}' "$filepath" 2>/dev/null || true)

  if [[ -n "$hex_lines" ]]; then
    while IFS= read -r match_line; do
      [[ -z "$match_line" ]] && continue
      local line_num="${match_line%%:*}"
      local rest="${match_line#*:}"

      local hex_value
      hex_value=$(echo "$rest" | grep -oE '[0-9a-fA-F]{40,}' 2>/dev/null | head -1)

      if [[ -z "$hex_value" ]]; then
        continue
      fi

      local entropy
      entropy=$(calculate_entropy_int "$hex_value")

      if [[ "$entropy" -ge "$threshold" ]]; then
        local entropy_display="$((entropy / 100)).$((entropy % 100))"
        local finding="${filepath}|${line_num}|medium|EN-007|High-entropy hex string detected (entropy: ${entropy_display}, length: ${#hex_value})|Verify whether this hex string is a secret|${hex_value:0:40}..."

        if is_allowlisted "$finding"; then
          continue
        fi

        FINDINGS+=("$finding")
      fi
    done <<< "$hex_lines"
  fi
}

# ============================================================================
# File-Level Checks
# ============================================================================

# Check for SSH private key content (multi-line detection)
check_ssh_key_content() {
  local filepath="$1"

  # Look for files that contain SSH key body patterns (long base64 blocks after key header)
  if grep -q "BEGIN.*PRIVATE KEY" "$filepath" 2>/dev/null; then
    local line_num
    line_num=$(grep -n "BEGIN.*PRIVATE KEY" "$filepath" 2>/dev/null | head -1 | cut -d: -f1)
    # Already caught by PK patterns, but mark SSH key content specifically
    if grep -qE "^[A-Za-z0-9+/]{64,}$" "$filepath" 2>/dev/null; then
      FINDINGS+=("${filepath}|${line_num:-1}|critical|PK-009|SSH private key content detected (base64 body pattern)|Remove the SSH key file from source control immediately|Private key body content detected")
    fi
  fi
}

# Check for PEM content embedded in string literals
check_pem_inline() {
  local filepath="$1"

  # Look for multi-line strings containing key material
  local pem_lines
  pem_lines=$(grep -cnE '\\n[A-Za-z0-9+/]{60,}\\n' "$filepath" 2>/dev/null || echo "0")

  if [[ "$pem_lines" -gt 0 ]]; then
    if grep -q "PRIVATE KEY\|private.key\|privateKey" "$filepath" 2>/dev/null; then
      FINDINGS+=("${filepath}|1|critical|PK-014|PEM-encoded key content embedded in string literal|Extract to a file and load at runtime; never embed key material in code|PEM content in string literal")
    fi
  fi
}

# Check for Terraform state secrets
check_terraform_state() {
  local filepath="$1"
  local basename_f
  basename_f=$(basename "$filepath")

  if [[ "$basename_f" == "terraform.tfstate" || "$basename_f" == "*.tfstate" ]]; then
    if grep -qE "(password|secret|key|token)" "$filepath" 2>/dev/null; then
      FINDINGS+=("${filepath}|1|high|CL-013|Terraform state file with potential secrets detected|Encrypt Terraform state; use remote state with access controls|Terraform state file in source")
    fi
  fi
}

# Run all file-level checks for a file
run_file_level_checks() {
  local filepath="$1"

  check_ssh_key_content "$filepath"
  check_pem_inline "$filepath"
  check_terraform_state "$filepath"
}

# ============================================================================
# Score Calculation & Grading
# ============================================================================

# Calculate a secret exposure score based on findings.
# Score starts at 100 (clean) and decreases with each finding.
# critical=25pts, high=15pts, medium=8pts, low=3pts
calculate_score() {
  local score=100

  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r _file _line severity _check_id _desc _rec _text <<< "$finding"
    local points
    points=$(severity_to_points "$severity")
    score=$((score - points))
  done

  # Floor at 0
  if [[ $score -lt 0 ]]; then
    score=0
  fi

  echo "$score"
}

# Convert score to letter grade
score_to_grade() {
  local score="$1"
  if [[ $score -ge 90 ]]; then echo "A"
  elif [[ $score -ge 80 ]]; then echo "B"
  elif [[ $score -ge 70 ]]; then echo "C"
  elif [[ $score -ge 60 ]]; then echo "D"
  else echo "F"
  fi
}

# Grade color
grade_color() {
  local grade="$1"
  case "$grade" in
    A) echo "$GREEN" ;;
    B) echo "$GREEN" ;;
    C) echo "$YELLOW" ;;
    D) echo "$YELLOW" ;;
    F) echo "$RED" ;;
    *) echo "$NC" ;;
  esac
}

# Severity color
severity_color() {
  local severity="$1"
  case "$severity" in
    critical) echo "$RED" ;;
    high)     echo "$MAGENTA" ;;
    medium)   echo "$YELLOW" ;;
    low)      echo "$CYAN" ;;
    *)        echo "$NC" ;;
  esac
}

# ============================================================================
# Output Formatting
# ============================================================================

# Print findings to stdout
print_findings() {
  local count=0
  local crit_count=0
  local high_count=0
  local med_count=0
  local low_count=0

  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r file line severity check_id description recommendation matched_text <<< "$finding"
    count=$((count + 1))

    case "$severity" in
      critical) crit_count=$((crit_count + 1)) ;;
      high)     high_count=$((high_count + 1)) ;;
      medium)   med_count=$((med_count + 1)) ;;
      low)      low_count=$((low_count + 1)) ;;
    esac

    local sev_col
    sev_col=$(severity_color "$severity")

    echo -e "  ${sev_col}${severity^^}${NC} ${DIM}${check_id}${NC} ${file}:${line}"
    echo -e "    ${description}"
    echo -e "    ${DIM}Matched: ${matched_text}${NC}"
    echo -e "    ${DIM}Fix: ${recommendation}${NC}"
    echo ""
  done

  echo -e "${BOLD}--- Summary ---${NC}"
  echo -e "  Total findings: ${BOLD}$count${NC}"
  if [[ $crit_count -gt 0 ]]; then
    echo -e "  ${RED}Critical: $crit_count${NC}"
  fi
  if [[ $high_count -gt 0 ]]; then
    echo -e "  ${MAGENTA}High: $high_count${NC}"
  fi
  if [[ $med_count -gt 0 ]]; then
    echo -e "  ${YELLOW}Medium: $med_count${NC}"
  fi
  if [[ $low_count -gt 0 ]]; then
    echo -e "  ${CYAN}Low: $low_count${NC}"
  fi
}

# Print score and grade
print_score() {
  local score="$1"
  local grade
  grade=$(score_to_grade "$score")
  local gc
  gc=$(grade_color "$grade")

  echo ""
  echo -e "${BOLD}Secret Exposure Score: ${gc}${score}/100${NC} (Grade: ${gc}${BOLD}${grade}${NC})"

  if [[ $score -ge 70 ]]; then
    echo -e "${GREEN}PASS${NC} -- Score is above threshold (70)"
  else
    echo -e "${RED}FAIL${NC} -- Score is below threshold (70)"
  fi
}

# ============================================================================
# Main Scan Function
# ============================================================================

# do_secretscan_scan <target> <file_limit>
# file_limit: max files for free tier (0 = unlimited)
do_secretscan_scan() {
  local target="${1:-.}"
  local file_limit="${2:-0}"
  FINDINGS=()

  # Load allowlist
  load_allowlist "$target"

  # Load baseline if exists
  load_baseline "$target"

  # Discover files
  local -a files=()
  find_scannable_files "$target" files

  local total_files=${#files[@]}

  if [[ $total_files -eq 0 ]]; then
    echo -e "${GREEN}[SecretScan]${NC} No scannable files found in ${BOLD}$target${NC}"
    echo -e "  Clean scan -- no files to check."
    return 0
  fi

  # Apply file limit for free tier
  local scan_count=$total_files
  local limited=false
  if [[ $file_limit -gt 0 && $total_files -gt $file_limit ]]; then
    scan_count=$file_limit
    limited=true
    echo -e "${YELLOW}[SecretScan]${NC} Free tier: scanning $file_limit of $total_files files"
    echo -e "  ${DIM}Upgrade to Pro for unlimited scans: https://secretscan.pages.dev/pricing${NC}"
    echo ""
  fi

  echo -e "${BLUE}[SecretScan]${NC} Scanning ${BOLD}$scan_count${NC} files..."
  echo ""

  local i=0
  for filepath in "${files[@]}"; do
    if [[ $file_limit -gt 0 && $i -ge $file_limit ]]; then
      break
    fi

    # Pattern scan
    scan_file_with_patterns "$filepath"

    # File-level checks
    run_file_level_checks "$filepath"

    i=$((i + 1))
  done

  # Print results
  if [[ ${#FINDINGS[@]} -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}No secrets detected!${NC}"
    echo ""
    echo -e "Secret Exposure Score: ${GREEN}${BOLD}100/100${NC} (Grade: ${GREEN}${BOLD}A${NC})"
    echo -e "${GREEN}PASS${NC}"
    return 0
  fi

  print_findings

  local score
  score=$(calculate_score)
  print_score "$score"

  if [[ $limited == true ]]; then
    echo ""
    echo -e "${YELLOW}Note:${NC} Only $file_limit of $total_files files were scanned (free tier limit)."
    echo -e "  Upgrade to Pro for a complete scan: ${CYAN}https://secretscan.pages.dev/pricing${NC}"
  fi

  # Exit code
  if [[ $score -lt 70 ]]; then
    return 1
  fi
  return 0
}

# ============================================================================
# Deep Audit (Pro+)
# ============================================================================

do_secretscan_audit() {
  local target="${1:-.}"
  FINDINGS=()

  load_allowlist "$target"
  load_baseline "$target"

  local -a files=()
  find_scannable_files "$target" files

  local total_files=${#files[@]}

  if [[ $total_files -eq 0 ]]; then
    echo -e "${GREEN}[SecretScan]${NC} No scannable files found."
    return 0
  fi

  echo -e "${BLUE}[SecretScan]${NC} Deep audit: scanning ${BOLD}$total_files${NC} files with entropy analysis..."
  echo ""

  for filepath in "${files[@]}"; do
    # Full pattern scan
    scan_file_with_patterns "$filepath"

    # File-level checks
    run_file_level_checks "$filepath"

    # Deep entropy analysis
    scan_file_entropy "$filepath"
  done

  if [[ ${#FINDINGS[@]} -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}No secrets detected!${NC} (including entropy analysis)"
    echo ""
    echo -e "Secret Exposure Score: ${GREEN}${BOLD}100/100${NC} (Grade: ${GREEN}${BOLD}A${NC})"
    echo -e "${GREEN}PASS${NC}"
    return 0
  fi

  print_findings

  local score
  score=$(calculate_score)
  print_score "$score"

  if [[ $score -lt 70 ]]; then
    return 1
  fi
  return 0
}

# ============================================================================
# Report Generation (Pro+)
# ============================================================================

generate_secretscan_report() {
  local target="${1:-.}"
  FINDINGS=()

  load_allowlist "$target"
  load_baseline "$target"

  local -a files=()
  find_scannable_files "$target" files

  local total_files=${#files[@]}

  if [[ $total_files -eq 0 ]]; then
    echo -e "${GREEN}[SecretScan]${NC} No scannable files found."
    return 0
  fi

  echo -e "${BLUE}[SecretScan]${NC} Scanning ${BOLD}$total_files${NC} files for report..."

  for filepath in "${files[@]}"; do
    scan_file_with_patterns "$filepath"
    run_file_level_checks "$filepath"
  done

  local score
  score=$(calculate_score)
  local grade
  grade=$(score_to_grade "$score")
  local date_str
  date_str=$(date +%Y-%m-%d 2>/dev/null || echo "unknown")

  # Count severities
  local crit_count=0 high_count=0 med_count=0 low_count=0
  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r _ _ severity _ _ _ _ <<< "$finding"
    case "$severity" in
      critical) crit_count=$((crit_count + 1)) ;;
      high)     high_count=$((high_count + 1)) ;;
      medium)   med_count=$((med_count + 1)) ;;
      low)      low_count=$((low_count + 1)) ;;
    esac
  done

  local total_issues=${#FINDINGS[@]}

  # Build category breakdown
  local cat_breakdown=""
  local -A cat_counts=()
  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r _ _ _ check_id _ _ _ <<< "$finding"
    local prefix="${check_id%%-*}"
    cat_counts["$prefix"]=$(( ${cat_counts["$prefix"]:-0} + 1 ))
  done

  for cat in "${!cat_counts[@]}"; do
    local cat_label
    case "$cat" in
      SK) cat_label="API Keys & Tokens" ;;
      PW) cat_label="Passwords & Credentials" ;;
      PK) cat_label="Private Keys & Certificates" ;;
      CL) cat_label="Cloud & Infrastructure" ;;
      JW) cat_label="JWT & Session Secrets" ;;
      EN) cat_label="Generic High-Entropy" ;;
      *)  cat_label="$cat" ;;
    esac
    cat_breakdown="${cat_breakdown}| ${cat_label} | ${cat_counts[$cat]} |"$'\n'
  done

  # Build findings table
  local findings_table=""
  local idx=0
  for finding in "${FINDINGS[@]}"; do
    idx=$((idx + 1))
    IFS='|' read -r file line severity check_id description recommendation matched_text <<< "$finding"
    findings_table="${findings_table}| ${idx} | ${file} | ${line} | ${severity} | ${check_id} | ${description} |"$'\n'
  done

  # Build recommendations
  local recommendations=""
  if [[ $crit_count -gt 0 ]]; then
    recommendations="${recommendations}1. **CRITICAL:** ${crit_count} critical secrets found -- rotate all affected credentials immediately"$'\n'
  fi
  if [[ $high_count -gt 0 ]]; then
    recommendations="${recommendations}2. **HIGH:** ${high_count} high-severity findings -- remove hardcoded values and use environment variables"$'\n'
  fi
  if [[ $med_count -gt 0 ]]; then
    recommendations="${recommendations}3. **MEDIUM:** ${med_count} medium findings -- review and move sensitive config to secure storage"$'\n'
  fi
  if [[ $low_count -gt 0 ]]; then
    recommendations="${recommendations}4. **LOW:** ${low_count} low findings -- review for false positives and address as needed"$'\n'
  fi

  # Get project name
  local project_name
  project_name=$(basename "$(cd "$target" 2>/dev/null && pwd)" 2>/dev/null || echo "$target")

  # Read template and substitute
  local template_file="$SKILL_DIR/templates/report.md.tmpl"
  if [[ ! -f "$template_file" ]]; then
    echo -e "${RED}[SecretScan]${NC} Report template not found: $template_file"
    return 1
  fi

  local report
  report=$(cat "$template_file")
  report="${report//\{\{PROJECT\}\}/$project_name}"
  report="${report//\{\{VERSION\}\}/$SECRETSCAN_VERSION}"
  report="${report//\{\{DATE\}\}/$date_str}"
  report="${report//\{\{SECRETSCAN_SCORE\}\}/$score}"
  report="${report//\{\{GRADE\}\}/$grade}"
  report="${report//\{\{FILES_SCANNED\}\}/$total_files}"
  report="${report//\{\{TOTAL_ISSUES\}\}/$total_issues}"
  report="${report//\{\{CRITICAL_COUNT\}\}/$crit_count}"
  report="${report//\{\{HIGH_COUNT\}\}/$high_count}"
  report="${report//\{\{MEDIUM_COUNT\}\}/$med_count}"
  report="${report//\{\{LOW_COUNT\}\}/$low_count}"
  report="${report//\{\{CATEGORY_BREAKDOWN\}\}/$cat_breakdown}"
  report="${report//\{\{FINDINGS_TABLE\}\}/$findings_table}"
  report="${report//\{\{RECOMMENDATIONS\}\}/$recommendations}"

  echo "$report"

  echo "" >&2
  echo -e "${GREEN}[SecretScan]${NC} Report generated. Score: ${BOLD}$score/100${NC} (Grade: ${BOLD}$grade${NC})" >&2
}

# ============================================================================
# SARIF Output (Team+)
# ============================================================================

generate_secretscan_sarif() {
  local target="${1:-.}"
  FINDINGS=()

  load_allowlist "$target"
  load_baseline "$target"

  local -a files=()
  find_scannable_files "$target" files

  for filepath in "${files[@]}"; do
    scan_file_with_patterns "$filepath"
    run_file_level_checks "$filepath"
  done

  # Build SARIF JSON
  local sarif_rules=""
  local sarif_results=""
  local rule_idx=0
  local -A seen_rules=()

  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r file line severity check_id description recommendation matched_text <<< "$finding"

    # SARIF severity mapping
    local sarif_level
    case "$severity" in
      critical) sarif_level="error" ;;
      high)     sarif_level="error" ;;
      medium)   sarif_level="warning" ;;
      low)      sarif_level="note" ;;
      *)        sarif_level="note" ;;
    esac

    # Add rule definition if not seen before
    if [[ -z "${seen_rules[$check_id]:-}" ]]; then
      seen_rules["$check_id"]=1
      [[ -n "$sarif_rules" ]] && sarif_rules="${sarif_rules},"
      sarif_rules="${sarif_rules}
        {
          \"id\": \"${check_id}\",
          \"shortDescription\": { \"text\": \"${description}\" },
          \"helpUri\": \"https://secretscan.pages.dev/rules/${check_id}\",
          \"defaultConfiguration\": { \"level\": \"${sarif_level}\" }
        }"
    fi

    # Escape special chars in matched_text for JSON
    local escaped_text
    escaped_text=$(echo "$matched_text" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')

    # Add result
    [[ -n "$sarif_results" ]] && sarif_results="${sarif_results},"
    sarif_results="${sarif_results}
      {
        \"ruleId\": \"${check_id}\",
        \"level\": \"${sarif_level}\",
        \"message\": { \"text\": \"${description}\" },
        \"locations\": [
          {
            \"physicalLocation\": {
              \"artifactLocation\": { \"uri\": \"${file}\" },
              \"region\": { \"startLine\": ${line} }
            }
          }
        ],
        \"fixes\": [
          {
            \"description\": { \"text\": \"${recommendation}\" }
          }
        ]
      }"
  done

  # Output complete SARIF document
  cat <<SARIF_EOF
{
  "\$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "SecretScan",
          "version": "${SECRETSCAN_VERSION}",
          "informationUri": "https://secretscan.pages.dev",
          "rules": [${sarif_rules}
          ]
        }
      },
      "results": [${sarif_results}
      ]
    }
  ]
}
SARIF_EOF

  echo "" >&2
  echo -e "${GREEN}[SecretScan]${NC} SARIF output generated with ${#FINDINGS[@]} findings." >&2
}

# ============================================================================
# Baseline Management (Team+)
# ============================================================================

create_secretscan_baseline() {
  local target="${1:-.}"
  FINDINGS=()

  # Scan without loading existing baseline
  BASELINE_HASHES=()
  load_allowlist "$target"

  local -a files=()
  find_scannable_files "$target" files

  for filepath in "${files[@]}"; do
    scan_file_with_patterns "$filepath"
    run_file_level_checks "$filepath"
  done

  # Compute hashes for all findings
  local hashes_json="["
  local first=true
  for finding in "${FINDINGS[@]}"; do
    local hash
    hash=$(finding_hash "$finding")
    if [[ "$first" == true ]]; then
      first=false
    else
      hashes_json="${hashes_json},"
    fi
    hashes_json="${hashes_json}\"${hash}\""
  done
  hashes_json="${hashes_json}]"

  local date_str
  date_str=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date +%Y-%m-%d 2>/dev/null || echo "unknown")

  local baseline_file="$target/.secretscan-baseline.json"

  if command -v python3 &>/dev/null; then
    python3 -c "
import json
data = {
    'version': '1.0.0',
    'created': '$date_str',
    'tool': 'secretscan',
    'total_findings': ${#FINDINGS[@]},
    'hashes': json.loads('$hashes_json')
}
with open('$baseline_file', 'w') as f:
    json.dump(data, f, indent=2)
print('OK')
" 2>/dev/null
  else
    # Fallback: write JSON manually
    cat > "$baseline_file" <<BASELINE_EOF
{
  "version": "1.0.0",
  "created": "${date_str}",
  "tool": "secretscan",
  "total_findings": ${#FINDINGS[@]},
  "hashes": ${hashes_json}
}
BASELINE_EOF
  fi

  echo -e "${GREEN}[SecretScan]${NC} Baseline created: ${BOLD}$baseline_file${NC}"
  echo -e "  ${#FINDINGS[@]} findings baselined."
  echo -e "  Future scans will only report NEW secrets not in this baseline."
}

# ============================================================================
# Policy Enforcement (Team+)
# ============================================================================

do_secretscan_policy() {
  local target="${1:-.}"
  FINDINGS=()

  load_allowlist "$target"
  load_baseline "$target"

  # Load policy configuration from openclaw.json
  local severity_threshold="high"
  local -a ignore_checks=()
  local -a ignore_patterns_list=()

  if [[ -f "$OPENCLAW_CONFIG" ]]; then
    if command -v python3 &>/dev/null; then
      severity_threshold=$(python3 -c "
import json
try:
    with open('$OPENCLAW_CONFIG') as f:
        cfg = json.load(f)
    print(cfg.get('skills', {}).get('entries', {}).get('secretscan', {}).get('config', {}).get('severityThreshold', 'high'))
except: print('high')
" 2>/dev/null)

      while IFS= read -r check; do
        [[ -n "$check" ]] && ignore_checks+=("$check")
      done < <(python3 -c "
import json
try:
    with open('$OPENCLAW_CONFIG') as f:
        cfg = json.load(f)
    for c in cfg.get('skills', {}).get('entries', {}).get('secretscan', {}).get('config', {}).get('ignoreChecks', []):
        print(c)
except: pass
" 2>/dev/null)

      while IFS= read -r pat; do
        [[ -n "$pat" ]] && ignore_patterns_list+=("$pat")
      done < <(python3 -c "
import json
try:
    with open('$OPENCLAW_CONFIG') as f:
        cfg = json.load(f)
    for p in cfg.get('skills', {}).get('entries', {}).get('secretscan', {}).get('config', {}).get('ignorePatterns', []):
        print(p)
except: pass
" 2>/dev/null)
    fi
  fi

  # Run scan
  local -a files=()
  find_scannable_files "$target" files

  local total_files=${#files[@]}

  echo -e "${BLUE}[SecretScan]${NC} Enforcing policy on ${BOLD}$total_files${NC} files..."
  echo -e "  ${DIM}Severity threshold: $severity_threshold${NC}"
  echo ""

  for filepath in "${files[@]}"; do
    # Check file against ignore patterns
    local skip_file=false
    for pat in "${ignore_patterns_list[@]}"; do
      if echo "$filepath" | grep -q "$pat" 2>/dev/null; then
        skip_file=true
        break
      fi
    done
    [[ "$skip_file" == true ]] && continue

    scan_file_with_patterns "$filepath"
    run_file_level_checks "$filepath"
  done

  # Filter findings by severity threshold and ignored checks
  local threshold_level
  case "$severity_threshold" in
    critical) threshold_level=4 ;;
    high)     threshold_level=3 ;;
    medium)   threshold_level=2 ;;
    low)      threshold_level=1 ;;
    *)        threshold_level=3 ;;
  esac

  local -a policy_findings=()
  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r _ _ severity check_id _ _ _ <<< "$finding"

    # Check if this check is ignored
    local ignored=false
    for ic in "${ignore_checks[@]}"; do
      if [[ "$check_id" == "$ic" ]]; then
        ignored=true
        break
      fi
    done
    [[ "$ignored" == true ]] && continue

    # Check severity threshold
    local finding_level
    case "$severity" in
      critical) finding_level=4 ;;
      high)     finding_level=3 ;;
      medium)   finding_level=2 ;;
      low)      finding_level=1 ;;
      *)        finding_level=0 ;;
    esac

    if [[ $finding_level -ge $threshold_level ]]; then
      policy_findings+=("$finding")
    fi
  done

  # Replace FINDINGS with filtered results for output
  FINDINGS=("${policy_findings[@]}")

  if [[ ${#FINDINGS[@]} -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}Policy check passed!${NC} No policy violations found."
    return 0
  fi

  echo -e "${RED}${BOLD}Policy violations detected:${NC}"
  echo ""
  print_findings

  local score
  score=$(calculate_score)
  print_score "$score"

  if [[ $score -lt 70 ]]; then
    return 1
  fi
  return 0
}

# ============================================================================
# Hook Integration
# ============================================================================

# Called by lefthook pre-commit hook
hook_secretscan_check() {
  # Get list of staged files
  local staged_files
  staged_files=$(git diff --cached --name-only --diff-filter=ACMR 2>/dev/null || true)

  if [[ -z "$staged_files" ]]; then
    return 0
  fi

  FINDINGS=()
  load_allowlist "."
  load_baseline "."

  local file_count=0
  while IFS= read -r filepath; do
    [[ -z "$filepath" ]] && continue
    [[ ! -f "$filepath" ]] && continue

    # Skip excluded dirs and binary files
    is_excluded_dir "$filepath" && continue
    should_skip_file "$filepath" && continue

    scan_file_with_patterns "$filepath"
    run_file_level_checks "$filepath"

    file_count=$((file_count + 1))
  done <<< "$staged_files"

  if [[ ${#FINDINGS[@]} -eq 0 ]]; then
    echo -e "${GREEN}[SecretScan]${NC} No secrets detected in $file_count staged files."
    return 0
  fi

  # Check if any critical or high findings exist
  local has_blocking=false
  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r _ _ severity _ _ _ _ <<< "$finding"
    if [[ "$severity" == "critical" || "$severity" == "high" ]]; then
      has_blocking=true
      break
    fi
  done

  echo -e "${RED}${BOLD}[SecretScan] Secrets detected in staged files!${NC}"
  echo ""
  print_findings

  local score
  score=$(calculate_score)
  print_score "$score"

  if [[ "$has_blocking" == true ]]; then
    echo ""
    echo -e "${RED}Commit blocked.${NC} Remove secrets before committing."
    echo -e "  Run: ${CYAN}secretscan scan${NC} for details"
    echo -e "  Skip: ${DIM}git commit --no-verify${NC} (not recommended)"
    return 1
  fi

  return 0
}
