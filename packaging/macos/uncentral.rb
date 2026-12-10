cask "uncentral" do
  arch arm: "arm64", intel: "x86_64"

  version "0.1.3"
  sha256 arm:   :no_check,
         intel: :no_check

  url "https://github.com/wrong-nebula/uncentral/releases/download/v#{version}/Uncentral-#{version}-macos-#{arch}.dmg"
  name "Uncentral"
  desc "Setup-free decentralized P2P seeder for local open-weight AI models"
  homepage "https://github.com/wrong-nebula/uncentral"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :ventura"

  app "Uncentral.app"
  binary "#{appdir}/Uncentral.app/Contents/MacOS/uncentral-ctl"

  zap trash: [
    "~/Library/Application Support/org.uncentral.app",
    "~/Library/Caches/org.uncentral.app",
  ]
end
