#!/usr/bin/env bash
# Sequential, disposable VM matrix. Supply trusted x86_64 qcow2 cloud images.
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# == 0 )); then
  echo 'Usage: [FROM_REF=tag] [VM_FIRMWARE=uefi|bios] scripts/test-installer-vms.sh image.qcow2 ...' >&2
  exit 2
fi
: "${LIBVIRT_DEFAULT_URI:=qemu:///system}"
export LIBVIRT_DEFAULT_URI
: "${VM_DISK_DIR:?Set VM_DISK_DIR to an existing libvirt-accessible directory}"
: "${VM_NETWORK:=default}"
: "${VM_FIRMWARE:=uefi}"
: "${FROM_REF:=HEAD}"
expected="$(git show HEAD:VERSION)"
for tool in virsh virt-install cloud-localds qemu-img ssh ssh-keygen git; do command -v "$tool" >/dev/null; done
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
# No developer history, local .env, private keys or uncommitted code in guests.
git archive "$FROM_REF" >"$work/base.tar"
git archive HEAD >"$work/target.tar"
ssh-keygen -q -t ed25519 -C guardian-qa -N '' -f "$work/key"
test_vm() (
  set -euo pipefail
  image="$(realpath -e "$1")"
  d="$(mktemp -d "$VM_DISK_DIR/guardian-qa-XXXXXXXX")"
  name="$(basename "$d")"
  uuid="$(cat /proc/sys/kernel/random/uuid)"
  cleanup() {
    if [ "$(virsh domuuid "$name" 2>/dev/null || :)" = "$uuid" ]; then
      virsh destroy "$uuid" || return 1
    fi
    if virsh pool-dumpxml "$name" 2>/dev/null | grep -Fq "<path>$d</path>"; then
      virsh pool-destroy "$name"
      virsh pool-undefine "$name"
    fi
    rm -f -- "$d/os.qcow2" "$d/seed.img" "$d/vars.fd"
    rmdir "$d"
  }
  trap cleanup EXIT
  chmod 711 "$d"
  ssh-keygen -q -t ed25519 -C guardian-qa -N '' -f "$work/$name"
  cat >"$work/user-data" <<EOF
#cloud-config
hostname: ${name,,}
manage_etc_hosts: true
ssh_pwauth: false
ssh_deletekeys: true
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$work/$name")
  ed25519_public: $(cat "$work/$name.pub")
users:
- name: guardianqa
  shell: /bin/bash
  sudo: ALL=(ALL) NOPASSWD:ALL
  ssh_authorized_keys:
    - $(cat "$work/key.pub")
swap:
  filename: /swap.img
  size: 3221225472
EOF
  printf "instance-id: %s\nlocal-hostname: %s\n" "$uuid" "${name,,}" >"$work/meta-data"
  cloud-localds "$d/seed.img" "$work/user-data" "$work/meta-data"
  qemu-img create -f qcow2 -F qcow2 -b "$image" "$d/os.qcow2" 40G
  boot=()
  case "$VM_FIRMWARE" in
    uefi) boot=(--boot "uefi,nvram=$d/vars.fd") ;;
    bios) ;;
    *) exit 2 ;;
  esac
  virt-install --name "$name" --uuid "$uuid" --transient --memory 3072 --vcpus 2 \
    --machine q35 --os-variant generic --import "${boot[@]}" --disk "path=$d/os.qcow2,format=qcow2,bus=virtio" \
    --disk "path=$d/seed.img,device=cdrom,bus=sata,readonly=on" --network "network=$VM_NETWORK,model=virtio" \
    --graphics none --video vga --noautoconsole
  for _ in {1..100}; do
    ip=$(virsh domifaddr "$uuid" | awk '/ipv4/ {split($4,a,"/");print a[1];exit}')
    [[ -n "$ip" ]] && break
    sleep 3
  done
  [[ -n "$ip" ]]
  echo "$ip $(cat "$work/$name.pub")" >"$work/known"
  guest() {
    ssh -F /dev/null -o "UserKnownHostsFile=$work/known" -o StrictHostKeyChecking=yes \
      -o HostKeyAlgorithms=ssh-ed25519 -o BatchMode=yes -o ConnectTimeout=6 \
      -o IdentitiesOnly=yes -i "$work/key" "guardianqa@$ip" "$@"
  }
  for _ in {1..50}; do guest true && break; sleep 3; done
  guest 'cloud-init status --wait; test "$(id -un)" = guardianqa && sudo -n true'
  guest 'cat >base.tar' <"$work/base.tar"
  guest 'cat >target.tar' <"$work/target.tar"
  guest 'cat >check' <scripts/verify-installer-guest.sh
  guest "bash check '$expected' </dev/null"
  before=$(guest 'cat /proc/sys/kernel/random/boot_id')
  [[ -n "$before" ]]
  virsh reboot "$uuid"
  for _ in {1..60}; do
    sleep 3
    after=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || :)
    if [[ -n "$after" && "$after" != "$before" ]]; then
      guest "bash check '$expected' after-reboot </dev/null"
      exit 0
    fi
  done
  echo "Guest did not return after reboot" >&2
  exit 1
)
for image in "$@"; do
  echo "Testing $(basename "$image")"
  test_vm "$image"
  echo "PASS $(basename "$image")"
done
