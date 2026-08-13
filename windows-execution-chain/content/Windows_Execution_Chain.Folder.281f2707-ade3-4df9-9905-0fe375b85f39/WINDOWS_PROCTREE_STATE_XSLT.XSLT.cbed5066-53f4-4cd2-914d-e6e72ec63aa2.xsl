<?xml version="1.0" encoding="UTF-8"?>
<!--
  4688 process-creation records → Plan B TEMPORAL_STATE load format.

  Consumed by: kind: state_loader pipeline WINDOWS-PROCTREE-STATE-PIPELINE
  (JSONParser → Split → XSLT → PlanBFilter).

  PlanBFilter accepts plan-b:2 temporal-state elements (and reference-data:2).
  Map name MUST equal the PlanBDoc name (`proctree`, lowercase — PlanBFilter
  lowercases map names on write). See files/windows/TAXONOMY.md.

  Key:   host|pid  (decimal PID; TEMPORAL_STATE time axis handles PID reuse)
  Time:  process start / event timestamp
  Value: ParentCommand|ParentProcessId  (plain string)

  Input: same Fluent Bit winevt JSON envelope as windows-security.xslt.
  Only EventID 4688 emits rows; other IDs produce an empty plan-b document
  (no-op load).
-->
<xsl:stylesheet
    version="2.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns="plan-b:2"
    xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xpath-default-namespace="http://www.w3.org/2013/XSL/json"
    exclude-result-prefixes="xs">

  <xsl:output method="xml" indent="yes" encoding="UTF-8"/>

  <xsl:variable name="mapName" select="'proctree'"/>

  <xsl:template match="/map">
    <plan-b version="2.0"
             xsi:schemaLocation="plan-b:2 file://plan-b-v2.0.xsd">
      <xsl:apply-templates select="if (map) then map else ." mode="record"/>
    </plan-b>
  </xsl:template>

  <xsl:template match="map" mode="record">
    <xsl:variable name="eventId"
                  select="normalize-space((*[@key='EventID'], *[@key='event_id'])[1])"/>
    <xsl:if test="$eventId = '4688'">
      <xsl:variable name="host"
                    select="normalize-space((*[@key='host'], *[@key='Computer'],
                                             *[@key='ComputerName'])[1])"/>
      <xsl:variable name="childRaw"
                    select="normalize-space((*[@key='NewProcessId'],
                                             *[@key='ProcessId'])[1])"/>
      <xsl:variable name="parentRaw"
                    select="normalize-space((*[@key='ProcessId'],
                                             *[@key='ParentProcessId'],
                                             *[@key='CreatorProcessId'])[1])"/>
      <xsl:variable name="parentCmdRaw"
                    select="normalize-space((*[@key='ParentProcessName'],
                                             *[@key='CreatorProcessName'],
                                             *[@key='ParentImage'])[1])"/>
      <xsl:variable name="childPid">
        <xsl:call-template name="pid-decimal">
          <xsl:with-param name="value" select="$childRaw"/>
        </xsl:call-template>
      </xsl:variable>
      <xsl:variable name="parentPid">
        <xsl:call-template name="pid-decimal">
          <xsl:with-param name="value"
                          select="if (normalize-space(*[@key='NewProcessId']) != '')
                                  then $parentRaw else ''"/>
        </xsl:call-template>
      </xsl:variable>
      <xsl:variable name="parentCmd">
        <xsl:call-template name="basename">
          <xsl:with-param name="path" select="$parentCmdRaw"/>
        </xsl:call-template>
      </xsl:variable>
      <xsl:variable name="eventTime">
        <xsl:call-template name="event-time">
          <xsl:with-param name="value" select="normalize-space(*[@key='timestamp'])"/>
        </xsl:call-template>
      </xsl:variable>

      <xsl:if test="$host != '' and $childPid != '' and $eventTime != ''">
        <temporal-state>
          <map><xsl:value-of select="$mapName"/></map>
          <key><xsl:value-of select="concat($host, '|', $childPid)"/></key>
          <time><xsl:value-of select="$eventTime"/></time>
          <value>
            <xsl:value-of select="concat(
                if ($parentCmd != '') then $parentCmd else 'unknown',
                '|',
                if ($parentPid != '') then $parentPid else '0')"/>
          </value>
        </temporal-state>
      </xsl:if>
    </xsl:if>
  </xsl:template>

  <xsl:template name="pid-decimal">
    <xsl:param name="value"/>
    <xsl:variable name="v" select="normalize-space($value)"/>
    <xsl:choose>
      <xsl:when test="$v = '' or $v = '-' or $v = '0x0' or $v = '0x0000000000000000' or $v = '0'"/>
      <xsl:when test="matches($v, '^0[xX][0-9A-Fa-f]+$')">
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="upper-case(substring($v, 3))"/>
          <xsl:with-param name="acc" select="0"/>
        </xsl:call-template>
      </xsl:when>
      <xsl:when test="matches($v, '^\d+$')">
        <xsl:value-of select="$v"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:value-of select="$v"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="hex-to-dec">
    <xsl:param name="hex"/>
    <xsl:param name="acc" select="0"/>
    <xsl:choose>
      <xsl:when test="$hex = ''">
        <xsl:value-of select="$acc"/>
      </xsl:when>
      <xsl:otherwise>
        <xsl:variable name="ch" select="substring($hex, 1, 1)"/>
        <xsl:variable name="digits" select="'0123456789ABCDEF'"/>
        <xsl:variable name="n" select="string-length(substring-before($digits, $ch))"/>
        <xsl:call-template name="hex-to-dec">
          <xsl:with-param name="hex" select="substring($hex, 2)"/>
          <xsl:with-param name="acc" select="$acc * 16 + $n"/>
        </xsl:call-template>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="basename">
    <xsl:param name="path"/>
    <xsl:variable name="norm" select="translate(normalize-space($path), '\', '/')"/>
    <xsl:choose>
      <xsl:when test="$norm = '' or $norm = '-'"/>
      <xsl:otherwise>
        <xsl:value-of select="tokenize($norm, '/')[last()]"/>
      </xsl:otherwise>
    </xsl:choose>
  </xsl:template>

  <xsl:template name="event-time">
    <xsl:param name="value"/>
    <xsl:variable name="iso" select="replace($value, '^(\d{4}-\d{2}-\d{2}) ', '$1T')"/>
    <xsl:choose>
      <xsl:when test="matches($iso, '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}')">
        <xsl:variable name="frac"
                      select="replace($iso,
                                      '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.(\d+))?.*$',
                                      '$2')"/>
        <xsl:value-of select="concat(substring($iso, 1, 19), '.',
                                     substring(concat($frac, '000'), 1, 3), 'Z')"/>
      </xsl:when>
      <xsl:otherwise/>
    </xsl:choose>
  </xsl:template>

</xsl:stylesheet>
