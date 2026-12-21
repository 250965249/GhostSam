package com.snothin.ghostsam.data.channel

import android.content.Context
import java.io.File
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.snothin.ghostsam.data.Contract

/** App-hosted UAR backend. Mirrors DFRoot's execution model: stage files under
 *  app storage, then launch the native runner directly from nativeLibraryDir. */
internal class LocalUarBackend(private val context: Context) : ExploitBackend {

    override val kind: ExecutionMode = ExecutionMode.Local

    override val label: String = "Local UAR"

    private val root = rootDir(context).apply { mkdirs() }

    init {
        LocalSuDaemon.configure(socketPath(context))
    }

    private fun localFile(remotePath: String): File =
        if (remotePath.startsWith("/data/local/tmp/")) {
            File(root, remotePath.substringAfterLast('/'))
        } else {
            File(remotePath)
        }

    override fun isAvailable(): Boolean = isReady(context)

    override suspend fun readText(path: String): String = withContext(Dispatchers.IO) {
        runCatching { localFile(path).readText(Charsets.UTF_8) }.getOrDefault("")
    }

    override suspend fun writeFile(path: String, mode: String, source: InputStream) {
        withContext(Dispatchers.IO) {
            if (path == Contract.PRELOAD || path == Contract.PRELOAD_S22) {
                source.close()
                return@withContext
            }
            val file = localFile(path)
            file.parentFile?.mkdirs()
            source.use { input -> file.outputStream().use { input.copyTo(it) } }
        }
    }

    override suspend fun delete(paths: List<String>) {
        withContext(Dispatchers.IO) {
            paths.forEach {
                if (it == Contract.ROOT_PROOF) {
                    root.listFiles()
                        ?.filter { file ->
                            file.name == "root_proof" || file.name.startsWith("root_proof.")
                        }
                        ?.forEach { it.delete() }
                    return@forEach
                }
                val file = localFile(it)
                if (file.path.startsWith(root.path + File.separator)) file.delete()
            }
        }
    }

    override suspend fun makeExecutable(paths: List<String>) {
        withContext(Dispatchers.IO) {
            paths.forEach { localFile(it).setExecutable(true, false) }
        }
    }

    override suspend fun launch(payloadPath: String, env: Array<String>): Process =
        withContext(Dispatchers.IO) {
            val runner = File(context.applicationInfo.nativeLibraryDir, RUNNER_NAME)
            check(runner.isFile && runner.canExecute()) { "missing app-local UAR runner: ${runner.absolutePath}" }
            check(localFile(Contract.ROOT_HELPER).canExecute()) { "root helper not staged" }
            check(localFile(Contract.KSUD).isFile) { "ksud not staged" }
            val builder = ProcessBuilder(runner.absolutePath).redirectErrorStream(true)
            val processEnv = builder.environment()
            processEnv.remove("LD_PRELOAD")
            env.forEach { entry ->
                val split = entry.indexOf('=')
                if (split > 0) processEnv[entry.substring(0, split)] = entry.substring(split + 1)
            }
            processEnv["GHOSTSAM_UAR_HELPER"] = localFile(Contract.ROOT_HELPER).absolutePath
            processEnv["GHOSTSAM_KSUD_SOURCE"] = localFile(Contract.KSUD).absolutePath
            processEnv["GHOSTSAM_BOOT_STATE_PATH"] = localFile(Contract.BOOT_LOG).absolutePath
            processEnv[Contract.ENV_ROOT_PROOF] = localFile(Contract.ROOT_PROOF).absolutePath
            processEnv[Contract.ENV_SU_SOCKET] = socketPath(context)
            builder.start()
        }

    override fun execShell(cmd: Array<String>): Process =
        ProcessBuilder(*cmd).redirectErrorStream(true).start()

    companion object {
        private const val RUNNER_NAME = "libgsuar.so"

        private fun rootDir(context: Context): File = File(context.filesDir, "uar-local")

        internal fun socketPath(context: Context): String =
            File(rootDir(context), Contract.SOCKET.substringAfterLast('/')).absolutePath

        internal fun readBootState(context: Context): String? = runCatching {
            File(rootDir(context), Contract.BOOT_LOG.substringAfterLast('/'))
                .takeIf { it.isFile }
                ?.readText(Charsets.UTF_8)
        }.getOrNull()

        fun isReady(context: Context): Boolean =
            File(context.applicationInfo.nativeLibraryDir, RUNNER_NAME).let { it.isFile && it.canExecute() }
    }
}
