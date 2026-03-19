# Maintainer: Kief Studio <packages@kief.studio>
# Local development PKGBUILD — builds from the current source tree
pkgname=aur-scan
pkgver=0.1.1
pkgrel=1
pkgdesc="Security scanner for AUR packages - detect malicious PKGBUILDs before installation"
arch=('x86_64' 'aarch64')
url="https://github.com/KiefStudioMA/ks-aur-scanner"
license=('GPL-3.0-or-later')
depends=('gcc-libs' 'openssl')
makedepends=('cargo' 'git' 'clang')
optdepends=(
    'paru: AUR helper integration'
    'yay: AUR helper integration'
)
provides=('aur-scan' 'aur-scan-wrap' 'aur-scan-hook')
conflicts=('aur-scanner-git')

# No source — we build from the local working tree
source=()
sha256sums=()

prepare() {
    export RUSTUP_TOOLCHAIN=stable
    cargo fetch --manifest-path "$startdir/Cargo.toml" --target "$(rustc -vV | sed -n 's/host: //p')"
}

build() {
    export RUSTUP_TOOLCHAIN=stable
    export CARGO_TARGET_DIR="$startdir/target"
    cargo build --manifest-path "$startdir/Cargo.toml" --release --all
}

check() {
    export RUSTUP_TOOLCHAIN=stable
    export CARGO_TARGET_DIR="$startdir/target"
    cargo test --manifest-path "$startdir/Cargo.toml" --release --all
}

package() {
    # Install binaries
    install -Dm755 "$startdir/target/release/aur-scan" "$pkgdir/usr/bin/aur-scan"
    install -Dm755 "$startdir/target/release/aur-scan-wrap" "$pkgdir/usr/bin/aur-scan-wrap"
    install -Dm755 "$startdir/target/release/aur-scan-hook" "$pkgdir/usr/bin/aur-scan-hook"

    # Install shell integration
    install -Dm644 "$startdir/install/integration.bash" "$pkgdir/usr/share/aur-scan/integration.bash"
    install -Dm644 "$startdir/install/integration.zsh" "$pkgdir/usr/share/aur-scan/integration.zsh"

    # Install pacman hook example
    install -Dm644 "$startdir/install/aur-scan.hook" "$pkgdir/usr/share/aur-scan/aur-scan.hook.example"

    # Install license
    install -Dm644 "$startdir/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"

    # Install documentation
    install -Dm644 "$startdir/README.md" "$pkgdir/usr/share/doc/$pkgname/README.md"
}
