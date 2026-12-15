## Story

Put a trigger into a Word document that you write yourself. This deception has no file to download, so that the document fits where you place it. Word loads what a document links to when it opens it, also on the computer of an intruder who copied it. Two ways lead there:

- A linked image, whose URL belongs to an image honeytoken. The honeytoken answers with an invisible image of one pixel, and the request raises an event.
- An attached template on a remote host, whose name belongs to a DNS honeytoken. Word looks up the host before it reads the template, which raises an event, even when the connection to the host fails afterwards or the network blocks it.

## Setup

Write the document first. Give it content that an intruder wants to read where you place it, such as salary figures, a list of servers or the plan of a project. A document that holds nothing but a field stands out. Then follow one of the two sections below. Only then place the document where an intruder searches for valuable data, such as a file share of the finance or personnel department, a document management system or a backup, and record in the notes of the scenario where you placed it.

### Linked image

1. Create the image honeytoken "Image". Its URL replaces `Honeytoken-URL` below.
2. Place the cursor at an inconspicuous spot, for example at the end of the document, and press **Ctrl+F9**. Word inserts an empty field `{ }`.
3. Write between the braces, with the URL of the honeytoken instead of the placeholder:

   ```
   INCLUDEPICTURE "Honeytoken-URL" \d
   ```

   `\d` keeps Word from storing the image in the document, so that it loads it again with every opening.
4. Press **F9** to update the field, and save the document as `.docx`.

### Remote template

1. Create the DNS honeytoken "Host". Its name replaces `Honeytoken-Domain` below.
2. Save the document as `.docx`, rename the file to `.zip` and unpack it.
3. In `word/settings.xml`, add this element directly before the element `<w:defaultTabStop`. Word is strict about the order of the elements in this file:

   ```
   <w:attachedTemplate r:id="rId1"/>
   ```

4. Create the file `word/_rels/settings.xml.rels` with this content, or, if it exists, add the `Relationship` to it. Use the name of the honeytoken instead of the placeholder:

   ```
   <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
   <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
     <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="file:///\\Honeytoken-Domain\templates\normal.dotx" TargetMode="External"/>
   </Relationships>
   ```

5. Pack the files again, with `[Content_Types].xml` first, and rename the file back to `.docx`.

## Testing

Open the document in Word on a computer with access to the internet and click `Enable Editing`. Within a minute, the scenario shows an incident. Close the incident after the test.

To check only the honeytokens, run `curl Honeytoken-URL` for the image and `nslookup Honeytoken-Domain` for the template, with the value of the honeytoken instead of the placeholder.

## Limits

- Word opens documents from the internet and from some network shares in `Protected View`, which loads neither images nor remote templates. Only `Enable Editing` sends the request or starts the lookup.
- Mail gateways and previews can load the image without anyone opening the document. Do not send the document by mail.
- Other programs, such as LibreOffice or a viewer in the browser, may not load linked images and do not load the template.
- The template needs a lookup that reaches the DNS role of Nyktus. A network without name resolution to the internet, or a resolver that answers from its cache, prevents it.
- The host name is a random label under the zone of your DNS role. An intruder who unpacks the document can find it unusual.
