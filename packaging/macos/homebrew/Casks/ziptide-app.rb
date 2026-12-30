cask "ziptide-app" do
  version "1.3.0"
  sha256 "1380856b576b04269a1c57d9c16a2b9b2b09e21407a944450ddf60b746fd3bdb"

  url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/Ziptide-#{version}-macos-universal2.dmg"
  name "Ziptide"
  desc "Zero-telemetry native macOS archive manager with Quick Look and MDM governance"
  homepage "https://github.com/BlueBlock/Ziptide"

  depends_on macos: ">= :ventura"

  app "Ziptide.app"
  binary "#{appdir}/Ziptide.app/Contents/Helpers/ziptide"
  binary "#{appdir}/Ziptide.app/Contents/Helpers/ziptide-tui"

  zap trash: [
    "~/Library/Preferences/io.github.blueblock.ziptide.plist",
    "~/Library/Caches/io.github.blueblock.ziptide",
  ]
end
