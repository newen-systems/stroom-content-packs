<?xml version="1.0" encoding="UTF-8"?>
<!--
  records:2 (bitPosition,flag) -> reference-data:2 for the UAC_BITMAP map.

  Keys are 0-based bit POSITIONS: stroom:bitmap-lookup('UAC_BITMAP', $uac)
  decomposes $uac into its set bits and looks each position up individually,
  so gaps (undefined UAC bits 2, 10, 14, 15, 25) are simply absent - an
  undefined bit is never set in real data and therefore never queried.

  Map name must match the event XSLT's stroom:bitmap-lookup('UAC_BITMAP', ...).
  version="2.0.1" is required by the schema.
-->
<xsl:stylesheet
    version="2.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns="reference-data:2"
    xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xpath-default-namespace="records:2"
    exclude-result-prefixes="xs">

  <xsl:output method="xml" indent="yes" encoding="UTF-8"/>

  <xsl:template match="/records">
    <referenceData
        xsi:schemaLocation="reference-data:2 file://reference-data-v2.0.xsd"
        version="2.0.1">
      <xsl:apply-templates select="record"/>
    </referenceData>
  </xsl:template>

  <xsl:template match="record">
    <xsl:variable name="bitPosition" select="normalize-space(data[@name='bitPosition']/@value)"/>
    <xsl:variable name="flag" select="normalize-space(data[@name='flag']/@value)"/>
    <xsl:if test="$bitPosition != '' and $flag != ''">
      <reference>
        <map>UAC_BITMAP</map>
        <key><xsl:value-of select="$bitPosition"/></key>
        <value><xsl:value-of select="$flag"/></value>
      </reference>
    </xsl:if>
  </xsl:template>

</xsl:stylesheet>
