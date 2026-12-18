package io.xudao.android.app

import android.content.res.AssetManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private const val LICENSE_DIR = "xudao/licenses"
private const val NOTICES = "THIRD-PARTY-NOTICES.txt"
private const val MAX_LICENSE_BYTES = 1024 * 1024

@Composable
internal fun LicensesScreen(onDismiss: () -> Unit) {
    val assets = LocalContext.current.assets
    val hasNotices by produceState<Boolean?>(null, assets) {
        value = withContext(Dispatchers.IO) {
            try {
                assets.list(LICENSE_DIR)?.contains(NOTICES) == true
            } catch (_: IOException) {
                false
            }
        }
    }
    var showNotices by rememberSaveable { mutableStateOf(false) }
    MoreDialog(stringResource(R.string.more_licenses), onDismiss) {
        if (hasNotices == true) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                SegmentedButton(
                    selected = !showNotices,
                    onClick = { showNotices = false },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                ) { Text(stringResource(R.string.more_gpl)) }
                SegmentedButton(
                    selected = showNotices,
                    onClick = { showNotices = true },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                ) { Text(stringResource(R.string.more_third_party)) }
            }
        }
        if (hasNotices != null) {
            val file = if (hasNotices == true && showNotices) NOTICES else "LICENSE"
            key(file) { LicenseBody(assets, file) }
        }
    }
}

@Composable
private fun LicenseBody(assets: AssetManager, file: String) {
    val document by produceState<LicenseText?>(null, assets, file) {
        value = withContext(Dispatchers.IO) { readLicense(assets, file) }
    }
    val text = document
    if (text == null) {
        LinearProgressIndicator(Modifier.fillMaxWidth().padding(16.dp))
        return
    }
    LazyColumn(
        contentPadding = PaddingValues(start = 20.dp, top = 12.dp, end = 20.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (text.blocks.isEmpty()) {
            item { Text(stringResource(R.string.more_license_unavailable)) }
        }
        items(text.blocks) { block -> Text(block, style = MaterialTheme.typography.bodyMedium) }
        if (text.truncated) {
            item { Text(stringResource(R.string.more_license_limit), color = MaterialTheme.colorScheme.primary) }
        }
    }
}

private data class LicenseText(val blocks: List<String>, val truncated: Boolean)

private fun readLicense(assets: AssetManager, file: String): LicenseText = try {
    assets.open("$LICENSE_DIR/$file").use { stream ->
        val bytes = ByteArray(MAX_LICENSE_BYTES)
        var size = 0
        while (size < bytes.size) {
            val count = stream.read(bytes, size, bytes.size - size)
            if (count <= 0) break
            size += count
        }
        // A notice without paragraph breaks must still fit in bounded text layouts.
        val blocks = String(bytes, 0, size, Charsets.UTF_8).replace("\r\n", "\n")
            .splitToSequence("\n\n").filter { it.isNotBlank() }.flatMap { it.chunked(2048) }.toList()
        LicenseText(blocks, size == bytes.size && stream.available() > 0)
    }
} catch (_: IOException) {
    LicenseText(emptyList(), false)
}
