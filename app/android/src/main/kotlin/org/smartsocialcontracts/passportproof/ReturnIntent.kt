package org.smartsocialcontracts.passportproof

import android.content.Intent
import android.net.Uri
import org.smartsocialcontracts.passportproof.core.protocol.ReturnLink

/**
 * What opens a request's return link: the link itself, for an app that browses, and nothing of this app. No extras, no
 * flags, no chosen package: what receives it learns the address the requester gave and nothing else.
 */
fun returnIntent(link: ReturnLink): Intent = Intent(Intent.ACTION_VIEW, Uri.parse(link.url)).addCategory(Intent.CATEGORY_BROWSABLE)
