/*
 * testreader.c: regression test for the xmlTextReaderConstValue()
 * use-after-free reported in
 * https://gitlab.gnome.org/GNOME/libxml2/-/issues/1188
 *
 * xmlTextReaderConstValue() promises that the returned string stays
 * valid until the next Read(). But when the reader is positioned on
 * a namespace declaration, xmlTextReaderReadAttributeValue()
 * materializes the namespace URI into the reader-owned faketext
 * node, and a later ReadAttributeValue() call on another namespace
 * declaration freed the buffer holding the previously returned
 * value. A host that kept the pointer across the second call was
 * handed a dangling pointer.
 *
 * The fix retires superseded faketext contents instead of freeing
 * them; they are freed on the next Read(), Close() or Setup().
 * Under ASan this test aborts with a heap-use-after-free before
 * the fix (when the saved pointer is read after moving to the
 * second namespace declaration) and passes after it. Without a
 * sanitizer the test may still pass before the fix, since the
 * freed chunk is usually left intact; it is meant to be run
 * under ASan (see .gitlab-ci.yml).
 *
 * To compile on Unixes:
 * cc -o testreader `xml2-config --cflags` testreader.c `xml2-config --libs`
 *
 * See Copyright for the status of this software.
 */

#include "libxml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlreader.h>
#include <libxml/xmlstring.h>

static const char *doc =
    "<root xmlns:a=\"urn:test:first\" xmlns:b=\"urn:test:second\"/>";

int
main(void) {
    xmlTextReaderPtr reader;
    const xmlChar *value1, *value2;
    xmlChar *copy1 = NULL;
    int ret = 0;

    reader = xmlReaderForMemory(doc, (int) strlen(doc), NULL, NULL, 0);
    if (reader == NULL) {
        fprintf(stderr, "testreader: xmlReaderForMemory failed\n");
        return(1);
    }

    /* Move to the root element. */
    if (xmlTextReaderRead(reader) != 1) {
        fprintf(stderr, "testreader: first Read failed\n");
        ret = 1;
        goto done;
    }

    /* First namespace declaration. */
    if (xmlTextReaderMoveToFirstAttribute(reader) != 1) {
        fprintf(stderr, "testreader: MoveToFirstAttribute failed\n");
        ret = 1;
        goto done;
    }
    if (xmlTextReaderReadAttributeValue(reader) != 1) {
        fprintf(stderr, "testreader: first ReadAttributeValue failed\n");
        ret = 1;
        goto done;
    }
    value1 = xmlTextReaderConstValue(reader);
    if (value1 == NULL) {
        fprintf(stderr, "testreader: first ConstValue returned NULL\n");
        ret = 1;
        goto done;
    }
    copy1 = xmlStrdup(value1);
    if (copy1 == NULL) {
        fprintf(stderr, "testreader: out of memory\n");
        ret = 1;
        goto done;
    }

    /* Second namespace declaration. */
    if (xmlTextReaderMoveToAttribute(reader,
            BAD_CAST "xmlns:b") != 1) {
        fprintf(stderr, "testreader: MoveToAttribute(xmlns:b) failed\n");
        ret = 1;
        goto done;
    }
    if (xmlTextReaderReadAttributeValue(reader) != 1) {
        fprintf(stderr, "testreader: second ReadAttributeValue failed\n");
        ret = 1;
        goto done;
    }

    /*
     * The pointer from the first ConstValue() call must still be
     * valid here: no Read() happened in between. Before the fix
     * this reads freed memory (heap-use-after-free under ASan).
     */
    if (!xmlStrEqual(value1, copy1)) {
        fprintf(stderr, "testreader: first ConstValue pointer no longer "
                "matches its value\n");
        ret = 1;
        goto done;
    }

    value2 = xmlTextReaderConstValue(reader);
    if ((value2 == NULL) ||
        (!xmlStrEqual(value2, BAD_CAST "urn:test:second"))) {
        fprintf(stderr, "testreader: second ConstValue is wrong\n");
        ret = 1;
        goto done;
    }

done:
    if (copy1 != NULL)
        xmlFree(copy1);
    xmlFreeTextReader(reader);
    xmlCleanupParser();
    return(ret);
}
