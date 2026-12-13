# Homebrew cask skeleton for a personal tap (applab-nl/homebrew-tap).
# Fill in version and sha256 from notarize.sh output.
cask "passgate" do
  version "0.1.0"
  sha256 "a4dcbb91864e150160d94b26e1aec314fe43194ef5d39464725bf94a422508f1"

  url "https://github.com/applab-nl/passgate/releases/download/v#{version}/Passgate-#{version}.zip"
  name "Passgate"
  desc "Touch ID gated command-line client for Proton Pass (unofficial)"
  homepage "https://github.com/applab-nl/passgate"

  depends_on macos: ">= :ventura"
  depends_on arch: :arm64

  app "Passgate.app"
  binary "pgate"

  # The background agent is registered by the app itself (SMAppService),
  # so macOS attributes it to Passgate in Login Items & Extensions.
  postflight do
    system_command "#{appdir}/Passgate.app/Contents/MacOS/pgated",
                   args: ["--register"],
                   must_succeed: false
  end

  uninstall_preflight do
    system_command "#{appdir}/Passgate.app/Contents/MacOS/pgated",
                   args: ["--unregister"],
                   must_succeed: false
  end

  caveats <<~EOS
    Run `pgate login` to log in. Trust the Touch ID dialog, not the terminal.
    Passgate is unofficial and not affiliated with Proton AG.
  EOS
end
