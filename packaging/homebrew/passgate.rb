# Homebrew cask for the applab-nl/homebrew-tap tap (Casks/passgate.rb there).
# After a release, update version and sha256 (release.sh prints the sha256).
cask "passgate" do
  version "0.2.0"
  sha256 "bf1819a7fe8397e4691f2377aa86a937cb808a004d0604a02b4ef9a6c8764b27"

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
  # that is not root-owned all the way up, copies pgate into a private
  # root-owned temp file, and checks its Developer ID signature there before
  # making it executable and moving it into place (the staged copy is
  # user-writable). Runs as root: asks for your password.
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
          if [ -L "$1" ] || [ ! -f "$1" ]; then
            echo "passgate: $1 is not a regular file; refusing to install it" >&2
            exit 1
          fi
          # mktemp creates the file 0600 and root-owned: whatever is read
          # stays private until the signature check has passed.
          tmp=$(/usr/bin/mktemp "$dir/.pgate.XXXXXX")
          /bin/cat "$1" > "$tmp"
          req='anchor apple generic and certificate leaf[subject.OU] = "SKY83A8GKX" and identifier "nl.applab.passgate.cli"'
          if ! /usr/bin/codesign --verify --strict --test-requirement="=$req" "$tmp"; then
            /bin/rm -f "$tmp"
            echo "passgate: pgate is not signed by Passgate's Developer ID; refusing to install it" >&2
            exit 1
          fi
          /usr/sbin/chown root:wheel "$tmp"
          /bin/chmod 0755 "$tmp"
          /bin/mv -f "$tmp" "$dir/pgate"
        SH
        sudo: true
    # The background agent is registered by the app itself (SMAppService),
    # so macOS attributes it to Passgate in Login Items & Extensions. It must
    # run as the user in their login session, and Homebrew's sandbox blocks
    # SMAppService. Privileged steps run outside the sandbox, so this one
    # steps back down to the user with `launchctl asuser` and `sudo -u`.
    run "/bin/sh",
        args:         ["-c",
                       'exec /bin/launchctl asuser "$(/usr/bin/id -u "$1")" /usr/bin/sudo -u "$1" "$2" "$3"',
                       "passgate-register", "{{user}}",
                       "{{appdir}}/Passgate.app/Contents/MacOS/pgated", "--register"],
        sudo:         true,
        must_succeed: false
  end

  uninstall_preflight_steps do
    run "/bin/sh",
        args:         ["-c",
                       'exec /bin/launchctl asuser "$(/usr/bin/id -u "$1")" /usr/bin/sudo -u "$1" "$2" "$3"',
                       "passgate-unregister", "{{user}}",
                       "{{appdir}}/Passgate.app/Contents/MacOS/pgated", "--unregister"],
        sudo:         true,
        must_succeed: false
  end

  uninstall delete: "/usr/local/bin/pgate"

  zap trash: "~/Library/Application Support/Passgate"

  caveats <<~EOS
    pgate is installed to /usr/local/bin (owned by root): make sure that
    directory is on your PATH.

    Run `pgate status`, then `pgate login`.

    To uninstall: `pgate logout` first (it deletes the hardware key), then
    `brew uninstall --cask --zap passgate`.

    Trust the Touch ID dialog, not the terminal.
    Passgate is unofficial and not affiliated with Proton AG.
  EOS
end
