// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ZiptideMac",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(name: "ZiptideKit", targets: ["ZiptideKit"]),
        .executable(name: "Ziptide", targets: ["ZiptideApp"]),
    ],
    targets: [
        .target(
            name: "ZiptideKit",
            path: "Sources/ZiptideKit"
        ),
        .executableTarget(
            name: "ZiptideApp",
            dependencies: ["ZiptideKit"],
            path: "Sources/ZiptideApp"
        ),
        .testTarget(
            name: "ZiptideKitTests",
            dependencies: ["ZiptideKit"],
            path: "Tests/ZiptideKitTests"
        ),
    ]
)
