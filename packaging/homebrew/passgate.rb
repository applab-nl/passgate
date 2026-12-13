# Homebrew cask for the applab-nl/homebrew-tap tap (Casks/passgate.rb there).
# After a release, update version and sha256 (release.sh prints the sha256).
cask "passgate" do
  version "0.1.0"
  sha256 "a4dcbb91864e150160d94b26e1aec314fe43194ef5d39464725bf94a422508f1"

  url "https://github.com/applab-nl/passgate/releases/download/v#{version}/Passgate-#{version}.zip"
  name "Passgate"
  desc "Touch ID gated command-line client for Proton Pass (unofficial)"
  homepage "https://github.com/applab-nl/passgate"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: :ventura

  app "Passgate.app"

  # pgate goes to /usr/local/bin owned by root, NOT to Homebrew's bin: that
  # directory is writable by the user, so an agent could swap in a fake pgate
  # that your scripts would then call. The script refuses a /usr/local/bin
  # that is not root-owned all the way up, copies pgate to a root-owned temp
  # file, and checks its Developer ID signature there before moving it into
  # place (the staged copy is user-writable). Runs as root: asks for your password.
  postflight_steps do
    run "/bin/sh",
        args: ["-c", <<~'SH', "passgate-install", "{{staged_path}}/pgate"],
          set -eu
          dir=/usr/local/bin
          /bin/mkdir -p "$dir"
          d="$dir"
          while [ "$d" != "/" ]; do
            if [ -n "$(/usr/bin/find "$d" -maxdepth 0 \( ! -user root -o -perm +022 \))" ]; then
              echo "passgate: $d is not root-owned or is group/world-writable; refusing to install pgate" >&2
              exit 1
            fi
            d=$(/usr/bin/dirname "$d")
          done
          tmp=$(/usr/bin/mktemp "$dir/.pgate.XXXXXX")
          /usr/bin/install -m 0755 -o root -g wheel "$1" "$tmp"
          req='anchor apple generic and certificate leaf[subject.OU] = "SKY83A8GKX" and identifier "nl.applab.passgate.cli"'
          if ! /usr/bin/codesign --verify --strict --test-requirement="=$req" "$tmp"; then
            /bin/rm -f "$tmp"
            echo "passgate: pgate is not signed by Passgate's Developer ID; refusing to install it" >&2
            exit 1
          fi
          /bin/mv -f "$tmp" "$dir/pgate"
        SH
        sudo: true
    # The background agent is registered by the app itself (SMAppService),
    # so macOS attributes it to Passgate in Login Items & Extensions.
    run "Passgate.app/Contents/MacOS/pgated",
        base:         :appdir,
        args:         ["--register"],
        must_succeed: false
  end

  uninstall_preflight_steps do
    run "Passgate.app/Contents/MacOS/pgated",
        base:         :appdir,
        args:         ["--unregister"],
        must_succeed: false
  end

  uninstall delete: "/usr/local/bin/pgate"

  zap trash: "~/Library/Application Support/Passgate"

  caveats <<~EOS
    pgate is installed to /usr/local/bin (owned by root): make sure that
    directory is on your PATH.

    Run `pgate status`, then `pgate login`. If the daemon is not reachable,
    run: /Applications/Passgate.app/Contents/MacOS/pgated --register

    Trust the Touch ID dialog, not the terminal.
    Passgate is unofficial and not affiliated with Proton AG.
  EOS
end
