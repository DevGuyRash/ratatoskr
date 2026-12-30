// Ratatoskr for Swift, over the C ABI. Generated from the operation registry; do not edit.
// Calls block: make them away from the main actor.
import CRatatoskr
import Foundation

/// The call has no answer. `outcome` is the exact typed outcome, `code` its group.
public struct RtkError: Error {
    public let outcome: String
    public let code: UInt32
}

/// `outcome` is nil when the operation completed. `result` can come with either.
public struct Answer {
    public let document: [String: Any]
    public let code: UInt32
    private var reply: [String: Any] { document["reply"] as? [String: Any] ?? [:] }
    public var outcome: String? { reply["outcome"] as? String }
    public var result: Any? { reply["result"] }
    public var proposal: Any? { reply["proposal_id"] }
    public var reason: String? { reply["reason"] as? String }
}

private func failure(_ result: rtk_result) -> RtkError {
    let text = withUnsafeBytes(of: result.outcome) { bytes in
        String(decoding: bytes.prefix(Int(result.outcome_len)), as: UTF8.self)
    }
    return RtkError(outcome: text, code: result.code)
}

@discardableResult
private func checked(_ result: rtk_result) throws -> UInt64 {
    guard result.code == 0 else {
        if result.value != 0 { _ = rtk_free(result.value) }
        throw failure(result)
    }
    return result.value
}

private func answer(_ result: rtk_result) throws -> Answer {
    guard result.value != 0 else { throw failure(result) }
    defer { _ = rtk_free(result.value) }
    var bytes = [UInt8](repeating: 0, count: Int(try checked(rtk_buffer_len(result.value))))
    try checked(rtk_buffer_copy(result.value, &bytes, bytes.count))
    guard let document = try JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else {
        throw RtkError(outcome: "outcome-unknown", code: 6)
    }
    return Answer(document: document, code: result.code)
}

private func encoded(_ value: [String: Any]) throws -> [UInt8] {
    guard JSONSerialization.isValidJSONObject(value) else {
        throw RtkError(outcome: "malformed", code: 2)
    }
    return [UInt8](try JSONSerialization.data(withJSONObject: value))
}

/// The answers of a streaming operation.
public final class Answers {
    private var handle: UInt64
    fileprivate init(_ handle: UInt64) { self.handle = handle }
    /// The next answer, or nil when none came in time.
    public func next(timeoutMs: UInt32 = 60000) throws -> Answer? {
        let result = rtk_answers_next(handle, timeoutMs)
        return result.code == 0 && result.value == 0 ? nil : try answer(result)
    }
    /// Wake whoever waits, from any thread.
    public func cancel() throws { try checked(rtk_stream_cancel(handle)) }
    public func close() throws {
        if handle != 0 { try checked(rtk_free(handle)) }
        handle = 0
    }
    deinit { if handle != 0 { _ = rtk_free(handle) } }
}

public final class Client {
    private var handle: UInt64
    private init(_ handle: UInt64) { self.handle = handle }

    private static func checkVersion() throws {
        guard rtk_abi_version() == abiVersion else {
            throw RtkError(outcome: "capability-absent", code: 4)
        }
    }
    /// A client of the daemon that runs for `stateDirectory`, or for the environment's.
    public static func daemon(stateDirectory: String? = nil, agent: String? = nil) throws -> Client {
        try checkVersion()
        var document: [String: Any] = [:]
        document["state_dir"] = stateDirectory
        document["agent"] = agent
        let data = try encoded(document)
        return Client(try checked(rtk_daemon_open(data, data.count)))
    }
    /// The endpoint of `stateDirectory`, in this process.
    public static func open(stateDirectory: String) throws -> Client {
        try checkVersion()
        let path = [UInt8](stateDirectory.utf8)
        let configuration = try checked(rtk_endpoint_open(path, path.count))
        defer { _ = rtk_free(configuration) }
        return Client(try checked(rtk_client_create(configuration)))
    }
    /// Reach a broker from an endpoint in this process.
    public func connect(endpoint: String, ca: [UInt8] = [], addresses: [String] = []) throws {
        let data = try encoded(["endpoint": endpoint, "ca": ca.map(Int.init), "addresses": addresses])
        let connector = try checked(rtk_connector_wss(data, data.count))
        defer { _ = rtk_free(connector) }
        try checked(rtk_client_connect(handle, connector))
    }
    public func call(_ operation: String, _ arguments: [String: Any]) throws -> Answer {
        let data = try encoded(["operation": operation, "arguments": arguments])
        return try answer(rtk_client_call(handle, data, data.count))
    }
    /// `secret.put` and `secret.restore` with the value they store. Wipe it afterwards.
    public func store(_ operation: String, _ arguments: [String: Any], secret: UnsafeRawBufferPointer) throws -> Answer {
        let data = try encoded(["operation": operation, "arguments": arguments])
        let value = secret.bindMemory(to: UInt8.self)
        return try answer(rtk_client_secret(handle, data, data.count, value.baseAddress, value.count))
    }
    public func watch(_ operation: String, _ arguments: [String: Any]) throws -> Answers {
        let data = try encoded(["operation": operation, "arguments": arguments])
        return Answers(try checked(rtk_answers_open(handle, data, data.count)))
    }
    /// Refused with `overloaded` while a call runs or a stream is open.
    public func close() throws {
        if handle != 0 { try checked(rtk_free(handle)) }
        handle = 0
    }
    deinit { if handle != 0 { _ = rtk_free(handle) } }
}

