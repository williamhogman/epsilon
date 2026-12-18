import Foundation
import Testing
@testable import EpsilonShared

@Suite("RpcClient Seam Tests")
struct RpcClientTests {
    @Test("ServerFrame decodes response and event frames")
    func serverFrameDecoding() throws {
        let respData = Data(#"{"frame":"response","id":1,"result":{"ok":true}}"#.utf8)
        let resp = try ServerFrame.decode(from: respData)
        guard case .response(let id, let result, let error) = resp else {
            Issue.record("Expected response frame")
            return
        }
        #expect(id == .number(1))
        #expect(result?["ok"]?.boolValue == true)
        #expect(error == nil)

        let evtData = Data(#"{"frame":"event","seq":7,"scope":{"kind":"global"},"event":{"type":"board_posted"}}"#.utf8)
        let evt = try ServerFrame.decode(from: evtData)
        guard case .event(let envelope) = evt else {
            Issue.record("Expected event frame")
            return
        }
        #expect(envelope.seq == 7)
        #expect(envelope.scope == .global)
        #expect(envelope.eventType == "board_posted")
    }
}
