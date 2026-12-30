// Ratatoskr for Kotlin on Android and the JVM, over the C ABI. Generated from the operation
// registry; do not edit. It needs JNA, and org.json where the platform has none.
// Calls block: make them away from the main thread.
package dev.ratatoskr

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Structure
import org.json.JSONArray
import org.json.JSONObject

@Structure.FieldOrder("code", "outcomeLen", "value", "outcome")
open class RtkResult : Structure() {
    @JvmField var code: Int = 0
    @JvmField var outcomeLen: Int = 0
    @JvmField var value: Long = 0
    @JvmField var outcome: ByteArray = ByteArray(192)
    class ByValue : RtkResult(), Structure.ByValue
}

/** A `size_t`, which is as wide as a pointer. */
class Size(value: Long = 0) : com.sun.jna.IntegerType(Native.SIZE_T_SIZE, value, true) {
    override fun toByte() = toInt().toByte()
    override fun toShort() = toInt().toShort()
}

private interface Abi : Library {
    fun rtk_abi_version(): Int
    fun rtk_endpoint_open(data: ByteArray, len: Size): RtkResult.ByValue
    fun rtk_daemon_open(data: ByteArray, len: Size): RtkResult.ByValue
    fun rtk_client_create(configuration: Long): RtkResult.ByValue
    fun rtk_connector_wss(data: ByteArray, len: Size): RtkResult.ByValue
    fun rtk_client_connect(client: Long, connector: Long): RtkResult.ByValue
    fun rtk_client_call(client: Long, data: ByteArray, len: Size): RtkResult.ByValue
    fun rtk_client_secret(client: Long, data: ByteArray, len: Size, secret: ByteArray, secretLen: Size): RtkResult.ByValue
    fun rtk_answers_open(client: Long, data: ByteArray, len: Size): RtkResult.ByValue
    fun rtk_answers_next(answers: Long, timeoutMs: Int): RtkResult.ByValue
    fun rtk_stream_cancel(stream: Long): RtkResult.ByValue
    fun rtk_buffer_len(buffer: Long): RtkResult.ByValue
    fun rtk_buffer_copy(buffer: Long, destination: ByteArray, capacity: Size): RtkResult.ByValue
    fun rtk_free(handle: Long): RtkResult.ByValue
}

private val abi: Abi by lazy {
    Native.load("rtk_ffi", Abi::class.java).also {
        if (it.rtk_abi_version() != ABI_VERSION) throw RtkException("capability-absent", 4)
    }
}

/** The call has no answer. `outcome` is the exact typed outcome, `code` its group. */
class RtkException(val outcome: String, val code: Int) : Exception(outcome)

/** `outcome` is null when the operation completed. `result` can come with either. */
class Answer(val document: JSONObject, val code: Int) {
    private val reply = document.getJSONObject("reply")
    private fun read(name: String): Any? = reply.opt(name).takeIf { it != JSONObject.NULL }
    val outcome: String? get() = read("outcome") as String?
    val result: Any? get() = read("result")
    val proposal: Any? get() = read("proposal_id")
    val reason: String? get() = read("reason") as String?
}

private fun failure(result: RtkResult) =
    RtkException(String(result.outcome, 0, result.outcomeLen, Charsets.UTF_8), result.code)

private fun checked(result: RtkResult): Long {
    if (result.code != 0) {
        if (result.value != 0L) abi.rtk_free(result.value)
        throw failure(result)
    }
    return result.value
}

private fun answer(result: RtkResult): Answer {
    if (result.value == 0L) throw failure(result)
    try {
        val bytes = ByteArray(checked(abi.rtk_buffer_len(result.value)).toInt())
        checked(abi.rtk_buffer_copy(result.value, bytes, Size(bytes.size.toLong())))
        return Answer(JSONObject(String(bytes, Charsets.UTF_8)), result.code)
    } finally {
        abi.rtk_free(result.value)
    }
}

private fun request(operation: String, arguments: Map<String, Any?>): ByteArray =
    JSONObject().put("operation", operation).put("arguments", JSONObject.wrap(arguments))
        .toString().toByteArray()

private fun size(bytes: ByteArray) = Size(bytes.size.toLong())

/** The answers of a streaming operation. */
class Answers internal constructor(private var handle: Long) : AutoCloseable {
    /** The next answer, or null when none came in time. */
    fun next(timeoutMs: Int = 60000): Answer? {
        val result = abi.rtk_answers_next(handle, timeoutMs)
        return if (result.code == 0 && result.value == 0L) null else answer(result)
    }
    /** Wake whoever waits, from any thread. */
    fun cancel() { checked(abi.rtk_stream_cancel(handle)) }
    override fun close() {
        if (handle != 0L) checked(abi.rtk_free(handle))
        handle = 0
    }
}

class Client private constructor(private var handle: Long) : AutoCloseable {
    companion object {
        /** A client of the daemon that runs for `stateDirectory`, or for the environment's. */
        fun daemon(stateDirectory: String? = null, agent: String? = null): Client {
            val data = JSONObject().putOpt("state_dir", stateDirectory).putOpt("agent", agent)
                .toString().toByteArray()
            return Client(checked(abi.rtk_daemon_open(data, size(data))))
        }
        /** The endpoint of `stateDirectory`, in this process. */
        fun open(stateDirectory: String): Client {
            val path = stateDirectory.toByteArray()
            val configuration = checked(abi.rtk_endpoint_open(path, size(path)))
            try {
                return Client(checked(abi.rtk_client_create(configuration)))
            } finally {
                abi.rtk_free(configuration)
            }
        }
    }
    /** Reach a broker from an endpoint in this process. */
    fun connect(endpoint: String, ca: ByteArray = ByteArray(0), addresses: List<String> = emptyList()) {
        val data = JSONObject().put("endpoint", endpoint)
            .put("ca", JSONArray(ca.map { it.toInt() and 0xff }))
            .put("addresses", JSONArray(addresses)).toString().toByteArray()
        val connector = checked(abi.rtk_connector_wss(data, size(data)))
        try {
            checked(abi.rtk_client_connect(handle, connector))
        } finally {
            abi.rtk_free(connector)
        }
    }
    fun call(operation: String, arguments: Map<String, Any?>): Answer {
        val data = request(operation, arguments)
        return answer(abi.rtk_client_call(handle, data, size(data)))
    }
    /** `secret.put` and `secret.restore` with the value they store. Wipe it afterwards. */
    fun store(operation: String, arguments: Map<String, Any?>, secret: ByteArray): Answer {
        val data = request(operation, arguments)
        return answer(abi.rtk_client_secret(handle, data, size(data), secret, size(secret)))
    }
    fun watch(operation: String, arguments: Map<String, Any?>): Answers {
        val data = request(operation, arguments)
        return Answers(checked(abi.rtk_answers_open(handle, data, size(data))))
    }
    /** Refused with `overloaded` while a call runs or a stream is open. */
    override fun close() {
        if (handle != 0L) checked(abi.rtk_free(handle))
        handle = 0
    }
}

