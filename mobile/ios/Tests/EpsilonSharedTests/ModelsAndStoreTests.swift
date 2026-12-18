import Foundation
import Testing
@testable import EpsilonShared

@Suite("Golden Fixture Decoding Tests")
struct ModelsAndStoreTests {
    private func loadFixture(_ name: String) throws -> Data {
        guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures") else {
            throw NSError(domain: "FixtureMissing", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing fixture \(name).json"])
        }
        return try Data(contentsOf: url)
    }

    @Test("All 15 live-captured golden fixtures decode cleanly")
    func decodeAllGoldenFixtures() throws {
        let decoder = JSONDecoder()
        _ = try decoder.decode(DaemonInfo.self, from: try loadFixture("daemon_info"))
        _ = try decoder.decode(ProjectListResponse.self, from: try loadFixture("project_list"))
        _ = try decoder.decode(MeshNodeSummaryResponse.self, from: try loadFixture("mesh_node_summary"))
        _ = try decoder.decode(MeshGatewaySnapshot.self, from: try loadFixture("mesh_gateway_snapshot"))
        _ = try decoder.decode(MeshListResponse.self, from: try loadFixture("mesh_list"))
        _ = try decoder.decode(MeshStatusResponse.self, from: try loadFixture("mesh_status"))
        _ = try decoder.decode(MeshBudgetSummaryResponse.self, from: try loadFixture("mesh_budget_summary"))
        _ = try decoder.decode(InboxListResponse.self, from: try loadFixture("inbox_list"))
        _ = try decoder.decode(SwarmListResponse.self, from: try loadFixture("swarm_list"))
        _ = try decoder.decode(SwarmStatusResponse.self, from: try loadFixture("swarm_status"))
        _ = try decoder.decode(BoardTailResponse.self, from: try loadFixture("board_tail"))
        _ = try decoder.decode(BoardListResponse.self, from: try loadFixture("board_list"))
        _ = try decoder.decode(UserAgentStatusResponse.self, from: try loadFixture("user_agent_status"))
        _ = try decoder.decode(SessionListResponse.self, from: try loadFixture("session_list"))
        _ = try decoder.decode(SessionOpenResponse.self, from: try loadFixture("session_open"))
    }
}
